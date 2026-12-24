use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use cordis_core::lock::lock;

use crate::format::{EncodeScratch, FormatOptions, OutputFormat, encode_validated_record_into, validate_record_format};
use crate::level::{LogLevelFilter, LoggerLevel, lookup_prefix};
use crate::message::Message;

pub const DEFAULT_QUEUE_CAPACITY: usize = 4_096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExporterConfig {
  pub levels: Option<HashMap<String, u8>>,
  pub format: OutputFormat,
  pub timestamps: bool,
  pub ansi: bool,
}
impl Default for ExporterConfig {
  fn default() -> Self {
    Self { levels: None, format: OutputFormat::default(), timestamps: true, ansi: false }
  }
}
impl ExporterConfig {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn with_default_level(mut self, level: u8) -> Self {
    self.levels.get_or_insert_default().insert("default".into(), level);
    self
  }
  pub fn set_level_filter(&mut self, filter: &LogLevelFilter) {
    let mut map = HashMap::with_capacity(filter.targets_len() + usize::from(filter.default_level().is_some()));
    if let Some(d) = filter.default_level() {
      map.insert("default".into(), d);
    }
    map.extend(filter.targets().map(|(t, l)| (t.to_owned(), l)));
    self.levels = (!map.is_empty()).then_some(map);
  }
  pub fn with_format(mut self, format: OutputFormat) -> Self {
    self.format = format;
    self
  }
  pub fn with_timestamps(mut self, enabled: bool) -> Self {
    self.timestamps = enabled;
    self
  }
  pub fn with_ansi(mut self, enabled: bool) -> Self {
    self.ansi = enabled;
    self
  }
  pub fn effective_level(&self, name: &str, fallback: Option<u8>) -> u8 {
    let lvl = self.levels.as_ref().filter(|m| !m.is_empty()).and_then(|m| {
      if m.len() == 1
        && let Some(&d) = m.get("default")
      {
        return Some(d);
      }
      lookup_prefix(m, name).or_else(|| m.get("default").copied())
    });
    lvl.or(fallback).unwrap_or(LoggerLevel::Info.as_u8())
  }
}

pub trait Exporter: Send + Sync {
  fn config(&self) -> ExporterConfig {
    ExporterConfig::default()
  }
  fn export(&self, message: &Message) -> Result<(), String>;
  fn export_shared(&self, message: &Arc<Message>) -> Result<(), String> {
    self.export(message)
  }
  fn export_with_config(&self, message: &Arc<Message>, _config: &ExporterConfig) -> Result<(), String> {
    self.export_shared(message)
  }
  fn flush(&self) {}
}

#[derive(Default)]
pub(crate) struct ErrorSlot(AtomicBool, Mutex<Option<String>>);
impl ErrorSlot {
  pub(crate) fn get(&self) -> Option<String> {
    self.0.load(Ordering::Acquire).then(|| lock(&self.1).clone()).flatten()
  }
  pub(crate) fn set(&self, err: Option<String>) {
    if err.is_some() || self.0.load(Ordering::Acquire) {
      let has = err.is_some();
      *lock(&self.1) = err;
      self.0.store(has, Ordering::Release);
    }
  }
}

macro_rules! impl_sink_exporter {
  ($ty:ty) => {
    impl crate::sink::Exporter for $ty {
      fn config(&self) -> crate::sink::ExporterConfig {
        self.config.clone()
      }
      fn export(&self, msg: &crate::message::Message) -> Result<(), String> {
        self.write_record(&std::sync::Arc::new(msg.clone()), crate::format::FormatOptions::from_config(&self.config))
      }
      fn export_shared(&self, msg: &std::sync::Arc<crate::message::Message>) -> Result<(), String> {
        self.write_record(msg, crate::format::FormatOptions::from_config(&self.config))
      }
      fn export_with_config(&self, msg: &std::sync::Arc<crate::message::Message>, config: &crate::sink::ExporterConfig) -> Result<(), String> {
        self.write_record(msg, crate::format::FormatOptions::from_config(config))
      }
      fn flush(&self) {
        self.flush_sink();
      }
    }
    impl Drop for $ty {
      fn drop(&mut self) {
        self.shutdown_sink();
      }
    }
  };
}
#[cfg(not(target_arch = "wasm32"))]
pub(crate) use impl_sink_exporter;

#[cfg(target_arch = "wasm32")]
mod backend {
  use std::io::{self, Write};

  use super::*;
  use crate::level::LoggerType;

  pub(super) struct ConsoleBackend {
    scratch: Mutex<EncodeScratch>,
  }
  impl ConsoleBackend {
    pub(super) fn stdio() -> Self {
      Self { scratch: Mutex::new(EncodeScratch::new(256)) }
    }
    pub(super) fn write_record(&self, msg: &Arc<Message>, opts: FormatOptions, last_error: &Arc<ErrorSlot>) -> Result<(), String> {
      let res = validate_record_format(opts.format, msg).and_then(|()| {
        let mut scratch = lock(&self.scratch);
        encode_validated_record_into(opts, msg, &mut scratch)?;
        if matches!(msg.kind, LoggerType::Error | LoggerType::Warn) {
          io::stderr().write_all(&scratch.buf).map_err(|e| e.to_string())
        } else {
          io::stdout().write_all(&scratch.buf).map_err(|e| e.to_string())
        }
      });
      last_error.set(res.as_ref().err().cloned());
      res
    }
    pub(super) fn flush(&self) {
      let _ = io::stdout().flush();
      let _ = io::stderr().flush();
    }
    pub(super) fn shutdown(&self) {
      self.flush();
    }
  }
}

#[cfg(not(target_arch = "wasm32"))]
mod backend {
  use std::io::{self, BufWriter, Write};
  use std::sync::{OnceLock, mpsc as std_mpsc};
  use std::thread;
  use std::time::{Duration, Instant};

  use super::*;
  use crate::level::LoggerType;

  const WORKER_BUF_INIT_CAP: usize = 256;
  const WORKER_BUF_MAX_RETAIN: usize = 64 * 1024;
  const WORKER_FLUSH_INTERVAL: Duration = Duration::from_millis(50);

  enum WorkerCmd<P = ()> {
    Write { msg: Arc<Message>, opts: FormatOptions, extra: P },
    Flush(std_mpsc::SyncSender<()>),
    FlushAsync,
    Shutdown,
  }
  struct WorkerHandle<P = ()> {
    tx: std_mpsc::SyncSender<WorkerCmd<P>>,
    join: Mutex<Option<thread::JoinHandle<()>>>,
  }
  impl<P: Send + 'static> WorkerHandle<P> {
    fn spawn_sink<S: Send + 'static>(
      name: &str, cap: usize, mut state: S, mut on_write: impl FnMut(&mut S, Arc<Message>, FormatOptions, P, &mut EncodeScratch) + Send + 'static,
      mut on_flush: impl FnMut(&mut S, bool) + Send + 'static,
    ) -> Result<Self, String> {
      let (tx, rx) = std_mpsc::sync_channel(cap);
      let handle = thread::Builder::new()
        .name(name.to_owned())
        .spawn(move || {
          let mut scratch = EncodeScratch::new(WORKER_BUF_INIT_CAP);
          let mut dirty_since: Option<Instant> = None;
          'worker: loop {
            let first = if let Some(since) = dirty_since {
              let rem = WORKER_FLUSH_INTERVAL.saturating_sub(since.elapsed());
              if rem.is_zero() {
                on_flush(&mut state, false);
                dirty_since = None;
                continue;
              }
              match rx.recv_timeout(rem) {
                Ok(cmd) => cmd,
                Err(std_mpsc::RecvTimeoutError::Timeout) => {
                  on_flush(&mut state, false);
                  dirty_since = None;
                  continue;
                }
                Err(std_mpsc::RecvTimeoutError::Disconnected) => break 'worker,
              }
            } else {
              match rx.recv() {
                Ok(cmd) => cmd,
                Err(_) => break 'worker,
              }
            };
            for cmd in std::iter::once(first).chain(rx.try_iter()) {
              match cmd {
                WorkerCmd::Write { msg, opts, extra } => {
                  on_write(&mut state, msg, opts, extra, &mut scratch);
                  scratch.maybe_shrink(WORKER_BUF_MAX_RETAIN);
                  dirty_since.get_or_insert_with(Instant::now);
                }
                WorkerCmd::Flush(ack) => {
                  on_flush(&mut state, true);
                  dirty_since = None;
                  let _ = ack.send(());
                }
                WorkerCmd::FlushAsync => {
                  on_flush(&mut state, false);
                  dirty_since = None;
                }
                WorkerCmd::Shutdown => {
                  on_flush(&mut state, true);
                  dirty_since = None;
                  break 'worker;
                }
              }
            }
          }
          if dirty_since.is_some() {
            on_flush(&mut state, true);
          }
        })
        .map_err(|e| format!("failed to spawn {name} worker: {e}"))?;
      Ok(Self { tx, join: Mutex::new(Some(handle)) })
    }
    fn try_send(&self, cmd: WorkerCmd<P>, last_error: &ErrorSlot, label: &str) -> Result<(), String> {
      match self.tx.try_send(cmd) {
        Ok(()) => Ok(()),
        Err(std_mpsc::TrySendError::Full(_)) => {
          let err = format!("{label} queue full; record dropped");
          last_error.set(Some(err.clone()));
          Err(err)
        }
        Err(std_mpsc::TrySendError::Disconnected(_)) => {
          let err = format!("{label} worker disconnected");
          last_error.set(Some(err.clone()));
          Err(err)
        }
      }
    }
    fn flush_blocking(&self) {
      let (ack_tx, ack_rx) = std_mpsc::sync_channel(1);
      if self.tx.send(WorkerCmd::Flush(ack_tx)).is_ok() {
        let _ = ack_rx.recv();
      }
    }
    fn flush_nonblocking(&self) {
      let _ = self.tx.try_send(WorkerCmd::FlushAsync);
    }
    fn shutdown_blocking(&self) {
      let _ = self.tx.send(WorkerCmd::Shutdown);
      if let Some(handle) = lock(&self.join).take() {
        let _ = handle.join();
      }
    }
  }

  fn send_record<P: Send + 'static>(worker: &Result<WorkerHandle<P>, String>, msg: &Arc<Message>, opts: FormatOptions, extra: P, last_error: &ErrorSlot, label: &str) -> Result<(), String> {
    match worker {
      Ok(w) => w.try_send(WorkerCmd::Write { msg: Arc::clone(msg), opts, extra }, last_error, label),
      Err(err) => {
        last_error.set(Some(err.clone()));
        Err(err.clone())
      }
    }
  }

  fn validate_for_slot(format: OutputFormat, msg: &Message, last_error: &ErrorSlot) -> Result<(), String> {
    validate_record_format(format, msg).inspect_err(|err| last_error.set(Some(err.clone())))
  }

  struct ConsoleSink {
    out: BufWriter<io::Stdout>,
    err: BufWriter<io::Stderr>,
    out_slots: Vec<Arc<ErrorSlot>>,
    err_slots: Vec<Arc<ErrorSlot>>,
  }
  impl ConsoleSink {
    fn stdio() -> Self {
      Self { out: BufWriter::new(io::stdout()), err: BufWriter::new(io::stderr()), out_slots: Vec::new(), err_slots: Vec::new() }
    }
    fn write_buf(&mut self, buf: &[u8], stderr: bool, slot: Arc<ErrorSlot>) {
      let (res, pending) = if stderr { (self.err.write_all(buf), &mut self.err_slots) } else { (self.out.write_all(buf), &mut self.out_slots) };
      match res {
        Ok(()) => {
          slot.set(None);
          if !pending.iter().any(|s| Arc::ptr_eq(s, &slot)) {
            pending.push(slot);
          }
        }
        Err(e) => slot.set(Some(e.to_string())),
      }
    }
    fn flush_stream<W: Write>(writer: &mut BufWriter<W>, slots: &mut Vec<Arc<ErrorSlot>>) {
      if !slots.is_empty() {
        let err = writer.flush().err().map(|e| e.to_string());
        for slot in slots.drain(..) {
          if let Some(ref msg) = err {
            slot.set(Some(msg.clone()));
          }
        }
      }
    }
    fn flush_dirty(&mut self) {
      Self::flush_stream(&mut self.out, &mut self.out_slots);
      Self::flush_stream(&mut self.err, &mut self.err_slots);
    }
  }

  static STDIO_WORKER: OnceLock<Result<WorkerHandle<Arc<ErrorSlot>>, String>> = OnceLock::new();
  fn stdio_worker() -> &'static Result<WorkerHandle<Arc<ErrorSlot>>, String> {
    STDIO_WORKER.get_or_init(|| {
      WorkerHandle::spawn_sink(
        "cordis-console-0",
        DEFAULT_QUEUE_CAPACITY,
        ConsoleSink::stdio(),
        |sink, msg, opts, slot, scratch| match encode_validated_record_into(opts, &msg, scratch) {
          Ok(()) => sink.write_buf(&scratch.buf, matches!(msg.kind, LoggerType::Error | LoggerType::Warn), slot),
          Err(e) => slot.set(Some(e)),
        },
        |sink, _| sink.flush_dirty(),
      )
    })
  }

  pub(crate) struct LazyWorker<S> {
    thread_name: &'static str,
    label: &'static str,
    init: Mutex<Option<S>>,
    worker: OnceLock<Result<WorkerHandle<()>, String>>,
  }
  impl<S: Send + 'static> LazyWorker<S> {
    pub(crate) fn new(thread_name: &'static str, label: &'static str, state: S) -> Self {
      Self { thread_name, label, init: Mutex::new(Some(state)), worker: OnceLock::new() }
    }
    pub(crate) fn write_record<W, F>(&self, msg: &Arc<Message>, opts: FormatOptions, last_error: &Arc<ErrorSlot>, mut on_write: W, mut on_flush: F) -> Result<(), String>
    where
      W: FnMut(&mut S, &mut bool, &Arc<Message>, &[u8]) -> Result<(), String> + Send + 'static,
      F: FnMut(&mut S) -> io::Result<()> + Send + 'static,
    {
      validate_for_slot(opts.format, msg, last_error)?;
      let worker = self.worker.get_or_init(|| {
        let state = lock(&self.init).take().ok_or_else(|| format!("{} state unavailable", self.label))?;
        let (w_slot, f_slot) = (Arc::clone(last_error), Arc::clone(last_error));
        WorkerHandle::spawn_sink(
          self.thread_name,
          DEFAULT_QUEUE_CAPACITY,
          (state, false),
          move |(state, dirty), msg, opts, (), scratch| {
            let res = encode_validated_record_into(opts, &msg, scratch).and_then(|()| on_write(state, dirty, &msg, &scratch.buf));
            w_slot.set(res.err());
          },
          move |(state, dirty), explicit| {
            if explicit || *dirty {
              *dirty = false;
              if let Err(e) = on_flush(state) {
                f_slot.set(Some(e.to_string()));
              }
            }
          },
        )
      });
      send_record(worker, msg, opts, (), last_error, self.label)
    }
    pub(crate) fn flush(&self) {
      if let Some(Ok(w)) = self.worker.get() {
        w.flush_blocking();
      }
    }
    pub(crate) fn shutdown(&self) {
      if let Some(Ok(w)) = self.worker.get() {
        w.shutdown_blocking();
      }
    }
  }

  pub(super) struct ConsoleBackend {
    wrote: AtomicBool,
  }
  impl ConsoleBackend {
    pub(super) fn stdio() -> Self {
      Self { wrote: AtomicBool::new(false) }
    }
    pub(super) fn write_record(&self, msg: &Arc<Message>, opts: FormatOptions, last_error: &Arc<ErrorSlot>) -> Result<(), String> {
      validate_for_slot(opts.format, msg, last_error)?;
      if !self.wrote.load(Ordering::Relaxed) {
        self.wrote.store(true, Ordering::Release);
      }
      send_record(stdio_worker(), msg, opts, Arc::clone(last_error), last_error, "console exporter")
    }
    pub(super) fn flush(&self) {
      if self.wrote.load(Ordering::Acquire)
        && let Some(Ok(w)) = STDIO_WORKER.get()
      {
        w.flush_blocking();
      }
    }
    pub(super) fn shutdown(&self) {
      if self.wrote.load(Ordering::Acquire)
        && let Some(Ok(w)) = STDIO_WORKER.get()
      {
        w.flush_nonblocking();
      }
    }
  }
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) use backend::LazyWorker;

pub struct ConsoleExporter {
  config: ExporterConfig,
  backend: backend::ConsoleBackend,
  last_error: Arc<ErrorSlot>,
}
impl Default for ConsoleExporter {
  fn default() -> Self {
    Self::with_config(ExporterConfig::default())
  }
}
impl ConsoleExporter {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn with_config(config: ExporterConfig) -> Self {
    Self { config, backend: backend::ConsoleBackend::stdio(), last_error: Arc::default() }
  }
  pub fn last_error(&self) -> Option<String> {
    self.last_error.get()
  }
  fn write_record(&self, msg: &Arc<Message>, opts: FormatOptions) -> Result<(), String> {
    self.backend.write_record(msg, opts, &self.last_error)
  }
  fn flush_sink(&self) {
    self.backend.flush();
  }
  fn shutdown_sink(&self) {
    self.backend.shutdown();
  }
}
impl_sink_exporter!(ConsoleExporter);
