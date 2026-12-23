use std::sync::Arc;

use crate::{Exporter, ExporterConfig, Message};

pub const DEFAULT_QUEUE_CAPACITY: usize = 1_024;

#[cfg(not(target_arch = "wasm32"))]
use std::sync::{Mutex, OnceLock};

#[cfg(not(target_arch = "wasm32"))]
use crate::lock;
#[cfg(not(target_arch = "wasm32"))]
use native::{CONSOLE_BUF_CAPACITY, ConsoleSink, WorkerHandle};
#[cfg(not(target_arch = "wasm32"))]
pub use native::{FileExporter, FileExporterConfig, RotationPolicy};

#[cfg(not(target_arch = "wasm32"))]
mod native {
  use std::collections::BTreeMap;
  use std::fs::{self, File};
  use std::io::{self, BufWriter, Write};
  use std::path::{Path, PathBuf};
  use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
  use std::sync::{Arc, Mutex, mpsc};
  use std::thread::{self, JoinHandle};

  use serde::{Deserialize, Serialize};

  use crate::{Exporter, ExporterConfig, LogValue, LoggerLevel, LoggerType, Message, OutputFormat, RedactConfig, encode_record_into, lock, now_ms};

  use super::DEFAULT_QUEUE_CAPACITY;

  pub(super) const CONSOLE_BUF_CAPACITY: usize = 8 * 1024;

  enum WorkerCmd {
    Record(Arc<Message>),
    Flush { ack: mpsc::SyncSender<()>, shutdown: bool },
  }

  pub(super) struct WorkerHandle {
    tx: Option<mpsc::SyncSender<WorkerCmd>>,
    closed: AtomicBool,
    worker: Mutex<Option<JoinHandle<()>>>,
    pending_dropped: Arc<AtomicU64>,
    total_dropped: Arc<AtomicU64>,
    error_latched: Arc<AtomicBool>,
    last_error: Arc<Mutex<Option<String>>>,
  }

  struct WorkerLoop<S, FRecord, FFlush> {
    sink: S,
    scratch: Vec<u8>,
    on_record: FRecord,
    on_flush: FFlush,
    pending_dropped: Arc<AtomicU64>,
    error_latched: Arc<AtomicBool>,
    last_error: Arc<Mutex<Option<String>>>,
    had_error: bool,
  }

  impl<S, FRecord, FFlush> WorkerLoop<S, FRecord, FFlush>
  where
    FRecord: FnMut(&mut S, &Message, &mut Vec<u8>) -> Result<(), String>,
    FFlush: FnMut(&mut S) -> Result<(), String>,
  {
    fn latch_error(&mut self, err: String) {
      *lock(&self.last_error) = Some(err);
      self.error_latched.store(true, Ordering::Release);
      self.had_error = true;
    }
    fn report_drops(&mut self) {
      if self.pending_dropped.load(Ordering::Relaxed) == 0 {
        return;
      }
      let dropped = self.pending_dropped.swap(0, Ordering::AcqRel);
      if dropped > 0
        && let Err(err) = (self.on_record)(&mut self.sink, &dropped_notice_message(dropped), &mut self.scratch)
      {
        self.latch_error(err);
      }
    }
    fn flush_sink(&mut self) {
      self.report_drops();
      if let Err(err) = (self.on_flush)(&mut self.sink) {
        self.latch_error(err);
      }
    }
  }

  impl WorkerHandle {
    pub(super) fn spawn<S, FRecord, FFlush>(thread_name: &str, capacity: usize, sink: S, on_record: FRecord, on_flush: FFlush) -> io::Result<Self>
    where
      S: Send + 'static,
      FRecord: FnMut(&mut S, &Message, &mut Vec<u8>) -> Result<(), String> + Send + 'static,
      FFlush: FnMut(&mut S) -> Result<(), String> + Send + 'static,
    {
      let (tx, rx) = mpsc::sync_channel::<WorkerCmd>(capacity.max(1));
      let (pending_dropped, total_dropped) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
      let (error_latched, last_error) = (Arc::new(AtomicBool::new(false)), Arc::new(Mutex::new(None::<String>)));
      let mut runner = WorkerLoop {
        sink,
        scratch: Vec::new(),
        on_record,
        on_flush,
        pending_dropped: Arc::clone(&pending_dropped),
        error_latched: Arc::clone(&error_latched),
        last_error: Arc::clone(&last_error),
        had_error: false,
      };
      let handle = thread::Builder::new().name(thread_name.to_owned()).spawn(move || {
        while let Ok(cmd) = rx.recv() {
          match cmd {
            WorkerCmd::Record(msg) => {
              runner.report_drops();
              match (runner.on_record)(&mut runner.sink, &msg, &mut runner.scratch) {
                Ok(()) if runner.had_error => {
                  *lock(&runner.last_error) = None;
                  runner.error_latched.store(false, Ordering::Release);
                  runner.had_error = false;
                }
                Ok(()) => {}
                Err(err) => runner.latch_error(err),
              }
            }
            WorkerCmd::Flush { ack, shutdown } => {
              runner.flush_sink();
              let _ = ack.send(());
              if shutdown {
                break;
              }
            }
          }
        }
        runner.flush_sink();
      })?;
      Ok(Self { tx: Some(tx), closed: AtomicBool::new(false), worker: Mutex::new(Some(handle)), pending_dropped, total_dropped, error_latched, last_error })
    }
    pub(super) fn disconnected(err: String) -> Self {
      Self {
        tx: None,
        closed: AtomicBool::new(true),
        worker: Mutex::new(None),
        pending_dropped: Arc::new(AtomicU64::new(0)),
        total_dropped: Arc::new(AtomicU64::new(0)),
        error_latched: Arc::new(AtomicBool::new(true)),
        last_error: Arc::new(Mutex::new(Some(err))),
      }
    }
    pub(super) fn enqueue(&self, msg: Arc<Message>) -> Result<(), String> {
      let Some(tx) = (!self.closed.load(Ordering::Acquire)).then_some(self.tx.as_ref()).flatten() else {
        return Err("logger worker unavailable".to_owned());
      };
      let latched = if self.error_latched.load(Ordering::Acquire) { lock(&self.last_error).clone() } else { None };
      match tx.try_send(WorkerCmd::Record(msg)) {
        Ok(()) => {}
        Err(mpsc::TrySendError::Full(_)) => {
          self.pending_dropped.fetch_add(1, Ordering::Relaxed);
          self.total_dropped.fetch_add(1, Ordering::Relaxed);
        }
        Err(mpsc::TrySendError::Disconnected(_)) => return Err("logger worker disconnected".to_owned()),
      }
      latched.map_or(Ok(()), Err)
    }
    fn send_flush(tx: &mpsc::SyncSender<WorkerCmd>, shutdown: bool) {
      let (ack, rx) = mpsc::sync_channel::<()>(1);
      if tx.send(WorkerCmd::Flush { ack, shutdown }).is_ok() {
        let _ = rx.recv();
      }
    }
    pub(super) fn flush(&self) {
      if !self.closed.load(Ordering::Acquire)
        && let Some(tx) = self.tx.as_ref()
      {
        Self::send_flush(tx, false);
      }
    }
    fn shutdown(&self) {
      if !self.closed.swap(true, Ordering::AcqRel)
        && let Some(tx) = self.tx.as_ref()
      {
        Self::send_flush(tx, true);
      }
      if let Some(handle) = lock(&self.worker).take() {
        let _ = handle.join();
      }
    }
    pub(super) fn dropped_count(&self) -> u64 {
      self.total_dropped.load(Ordering::Acquire)
    }
    pub(super) fn last_error(&self) -> Option<String> {
      lock(&self.last_error).clone()
    }
  }
  impl Drop for WorkerHandle {
    fn drop(&mut self) {
      self.shutdown();
    }
  }

  fn dropped_notice_message(dropped: u64) -> Message {
    Message {
      sn: 0,
      ts: now_ms(),
      name: Arc::from("logger"),
      kind: LoggerType::Warn,
      level: LoggerLevel::Warn.as_u8(),
      args: vec![LogValue::String(format!("dropped {dropped} log records due to full queue"))],
      bindings: Arc::new(BTreeMap::from([("dropped".to_owned(), LogValue::Uint(dropped))])),
    }
  }

  pub(super) enum ConsoleSink {
    Stdio { stdout: BufWriter<io::Stdout>, stderr: BufWriter<io::Stderr> },
    Custom(BufWriter<Box<dyn Write + Send>>),
  }

  impl ConsoleSink {
    pub(super) fn stdio() -> Self {
      Self::Stdio { stdout: BufWriter::with_capacity(CONSOLE_BUF_CAPACITY, io::stdout()), stderr: BufWriter::with_capacity(CONSOLE_BUF_CAPACITY, io::stderr()) }
    }

    pub(super) fn write_record(&mut self, format: OutputFormat, redact: Option<&RedactConfig>, msg: &Message, scratch: &mut Vec<u8>) -> Result<(), String> {
      encode_record_into(format, redact, msg, scratch)?;
      let immediate = matches!(msg.kind, LoggerType::Error | LoggerType::Warn);
      let w: &mut dyn Write = match self {
        Self::Stdio { stderr, .. } if immediate => stderr,
        Self::Stdio { stdout, .. } => stdout,
        Self::Custom(writer) => writer,
      };
      w.write_all(scratch).and_then(|()| if immediate { w.flush() } else { Ok(()) }).map_err(|e| e.to_string())
    }

    pub(super) fn flush(&mut self) -> Result<(), String> {
      match self {
        Self::Stdio { stdout, stderr } => stdout.flush().and(stderr.flush()).map_err(|e| e.to_string()),
        Self::Custom(writer) => writer.flush().map_err(|e| e.to_string()),
      }
    }
  }
  #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
  pub enum RotationPolicy {
    #[default]
    None,
    Daily,
    Size(u64),
    DailyOrSize(u64),
  }
  fn parse_byte_size(input: &str) -> Option<u64> {
    let trimmed = input.trim();
    let split = trimmed.bytes().position(|b| !b.is_ascii_digit()).unwrap_or(trimmed.len());
    let count: u64 = trimmed[..split].parse().ok()?;
    let mult: u64 = match trimmed[split..].trim().to_ascii_lowercase().as_str() {
      "" | "b" => 1,
      "kb" => 1 << 10,
      "mb" => 1 << 20,
      "gb" => 1 << 30,
      _ => return None,
    };
    count.checked_mul(mult).filter(|&b| b > 0)
  }
  impl RotationPolicy {
    pub fn parse(raw: &str) -> Result<Self, String> {
      let err = || format!("invalid log rotation policy \"{raw}\"");
      match raw.trim().to_ascii_lowercase().as_str() {
        "none" => Ok(Self::None),
        "daily" => Ok(Self::Daily),
        t => {
          let (p, s) = t.split_once(':').ok_or_else(err)?;
          let b = parse_byte_size(s).ok_or_else(err)?;
          match p {
            "size" => Ok(Self::Size(b)),
            "daily-or-size" => Ok(Self::DailyOrSize(b)),
            _ => Err(err()),
          }
        }
      }
    }
  }
  #[derive(Clone, Default)]
  pub struct FileExporterConfig {
    pub path: PathBuf,
    pub rotation: RotationPolicy,
    pub max_files: Option<usize>,
    pub exporter: ExporterConfig,
  }
  impl FileExporterConfig {
    pub fn new(path: impl Into<PathBuf>) -> Self {
      Self { path: path.into(), ..Self::default() }
    }
    pub fn with_rotation(mut self, rotation: RotationPolicy) -> Self {
      self.rotation = rotation;
      self
    }
    pub fn with_max_files(mut self, max_files: usize) -> Self {
      self.max_files = Some(max_files);
      self
    }
    pub fn with_exporter_config(mut self, exporter: ExporterConfig) -> Self {
      self.exporter = exporter;
      self
    }
  }
  fn open_log_file_nofollow(path: &Path) -> io::Result<(File, fs::Metadata)> {
    let file = cordis_fs::safe_open::open_file_nofollow(path, cordis_fs::safe_open::SafeOpenOptions::append_create())?;
    let meta = file.metadata()?;
    if !meta.is_file() {
      return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("log path {} is not a regular file", path.display())));
    }
    Ok((file, meta))
  }
  fn parse_rotated_archive(base_name: &str, file_name: &str) -> Option<(u64, u64)> {
    let rest = file_name.strip_prefix(base_name)?.strip_prefix('.')?;
    let (day_s, seq_s) = rest.split_once('.')?;
    if day_s.is_empty() || seq_s.is_empty() || !day_s.bytes().all(|b| b.is_ascii_digit()) || !seq_s.bytes().all(|b| b.is_ascii_digit()) {
      return None;
    }
    Some((day_s.parse().ok()?, seq_s.parse().ok()?))
  }
  fn parent_dir(path: &Path) -> &Path {
    path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."))
  }
  fn max_rotated_seq_for_day(path: &Path, target_day: u64) -> u64 {
    let Ok(entries) = fs::read_dir(parent_dir(path)) else {
      return 0;
    };
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    entries.flatten().filter_map(|e| e.file_name().to_str().and_then(|f| parse_rotated_archive(&name, f))).filter(|&(day, _)| day == target_day).map(|(_, seq)| seq).max().unwrap_or(0)
  }
  struct FileSink {
    config: FileExporterConfig,
    writer: BufWriter<File>,
    size: u64,
    active_day: u64,
    seq: u64,
  }
  impl FileSink {
    fn write_record(&mut self, msg: &Message, scratch: &mut Vec<u8>) -> Result<(), String> {
      encode_record_into(self.config.exporter.format, self.config.exporter.redact.as_ref(), msg, scratch)?;
      let rotated = self.maybe_rotate(msg.ts, scratch.len()).map_err(|e| e.to_string())?;
      self.writer.write_all(scratch).map_err(|e| e.to_string())?;
      self.size = self.size.saturating_add(scratch.len() as u64);
      if rotated && let Some(max) = self.config.max_files {
        self.prune_rotated(max);
      }
      Ok(())
    }
    fn flush(&mut self) -> Result<(), String> {
      self.writer.flush().map_err(|e| e.to_string())
    }
    fn maybe_rotate(&mut self, ts: u64, n: usize) -> io::Result<bool> {
      let day = ts / 86_400_000;
      let over = |lim| self.size.saturating_add(n as u64) > lim;
      let due = self.size > 0
        && match self.config.rotation {
          RotationPolicy::None => false,
          RotationPolicy::Daily => day > self.active_day,
          RotationPolicy::Size(lim) => over(lim),
          RotationPolicy::DailyOrSize(lim) => day > self.active_day || over(lim),
        };
      if !due {
        if self.size == 0 && day > self.active_day {
          self.active_day = day;
          self.seq = max_rotated_seq_for_day(&self.config.path, day);
        }
        return Ok(false);
      }
      self.writer.flush()?;
      let p = &self.config.path;
      let archive_day = self.active_day;
      let mut next_seq = self.seq.checked_add(1).ok_or_else(|| io::Error::other("rotation sequence overflow"))?;
      match fs::symlink_metadata(p) {
        Ok(meta) if !meta.is_file() => return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("log path {} is not a regular file", p.display()))),
        Ok(_) => {
          let name = p.file_name().unwrap_or_default().to_string_lossy();
          let target = loop {
            let candidate = p.with_file_name(format!("{name}.{archive_day}.{next_seq}"));
            match fs::symlink_metadata(&candidate) {
              Ok(_) => next_seq = next_seq.checked_add(1).ok_or_else(|| io::Error::other("rotation sequence overflow"))?,
              Err(e) if e.kind() == io::ErrorKind::NotFound => break candidate,
              Err(e) => return Err(e),
            }
          };
          if let Err(e) = fs::rename(p, &target)
            && e.kind() != io::ErrorKind::NotFound
          {
            return Err(e);
          }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
      }
      let (new_day, new_seq) = if day > self.active_day { (day, max_rotated_seq_for_day(p, day)) } else { (self.active_day, next_seq) };
      let (f, meta) = open_log_file_nofollow(p)?;
      self.writer = BufWriter::new(f);
      self.size = meta.len();
      self.active_day = new_day;
      self.seq = new_seq;
      Ok(true)
    }

    fn prune_rotated(&self, max: usize) {
      let p = &self.config.path;
      let Ok(entries) = fs::read_dir(parent_dir(p)) else {
        return;
      };
      let name = p.file_name().unwrap_or_default().to_string_lossy();
      let mut rot: Vec<((u64, u64), PathBuf)> = entries
        .flatten()
        .filter_map(|e| {
          let key = e.file_name().to_str().and_then(|f| parse_rotated_archive(&name, f))?;
          let path = e.path();
          fs::symlink_metadata(&path).is_ok_and(|meta| meta.file_type().is_file()).then_some((key, path))
        })
        .collect();
      rot.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
      for (_, old) in rot.into_iter().rev().skip(max) {
        if fs::symlink_metadata(&old).is_ok_and(|meta| meta.file_type().is_file()) {
          let _ = fs::remove_file(old);
        }
      }
    }
  }

  pub struct FileExporter {
    config: ExporterConfig,
    worker: WorkerHandle,
  }
  impl FileExporter {
    pub fn new(config: FileExporterConfig) -> io::Result<Self> {
      Self::with_queue_capacity(config, DEFAULT_QUEUE_CAPACITY)
    }
    pub fn with_queue_capacity(config: FileExporterConfig, capacity: usize) -> io::Result<Self> {
      if let Some(p) = config.path.parent().filter(|p| !p.as_os_str().is_empty()) {
        cordis_fs::safe_open::create_dir_all_nofollow(p, None)?;
      }
      let (f, meta) = open_log_file_nofollow(&config.path)?;
      let active_day = now_ms() / 86_400_000;
      let seq = max_rotated_seq_for_day(&config.path, active_day);
      let exporter_cfg = config.exporter.clone();
      let sink = FileSink { config, writer: BufWriter::new(f), size: meta.len(), active_day, seq };
      let worker = WorkerHandle::spawn("cordis-file-log", capacity, sink, FileSink::write_record, FileSink::flush)?;
      Ok(Self { config: exporter_cfg, worker })
    }
    pub fn dropped_count(&self) -> u64 {
      self.worker.dropped_count()
    }
    pub fn last_error(&self) -> Option<String> {
      self.worker.last_error()
    }
  }
  impl Exporter for FileExporter {
    fn config(&self) -> ExporterConfig {
      self.config.clone()
    }
    fn export(&self, msg: &Message) -> Result<(), String> {
      self.worker.enqueue(Arc::new(msg.clone()))
    }
    fn export_shared(&self, msg: &Arc<Message>) -> Result<(), String> {
      self.worker.enqueue(Arc::clone(msg))
    }
    fn flush(&self) {
      self.worker.flush();
    }
  }
}

pub struct ConsoleExporter {
  config: ExporterConfig,
  #[cfg(not(target_arch = "wasm32"))]
  capacity: usize,
  #[cfg(not(target_arch = "wasm32"))]
  pending_sink: Mutex<Option<ConsoleSink>>,
  #[cfg(not(target_arch = "wasm32"))]
  worker: OnceLock<WorkerHandle>,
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
    Self {
      config,
      #[cfg(not(target_arch = "wasm32"))]
      capacity: DEFAULT_QUEUE_CAPACITY,
      #[cfg(not(target_arch = "wasm32"))]
      pending_sink: Mutex::new(None),
      #[cfg(not(target_arch = "wasm32"))]
      worker: OnceLock::new(),
    }
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn with_writer<W: std::io::Write + Send + 'static>(config: ExporterConfig, writer: W) -> Self {
    Self::with_writer_and_capacity(config, writer, DEFAULT_QUEUE_CAPACITY)
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn with_writer_and_capacity<W: std::io::Write + Send + 'static>(config: ExporterConfig, writer: W, capacity: usize) -> Self {
    let sink = ConsoleSink::Custom(std::io::BufWriter::with_capacity(CONSOLE_BUF_CAPACITY, Box::new(writer)));
    Self { config, capacity, pending_sink: Mutex::new(Some(sink)), worker: OnceLock::new() }
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn dropped_count(&self) -> u64 {
    self.worker.get().map_or(0, WorkerHandle::dropped_count)
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn last_error(&self) -> Option<String> {
    self.worker.get().and_then(WorkerHandle::last_error)
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn worker(&self) -> &WorkerHandle {
    self.worker.get_or_init(|| {
      let sink = lock(&self.pending_sink).take().unwrap_or_else(ConsoleSink::stdio);
      Self::spawn_worker(self.config.format, self.config.redact.clone(), sink, self.capacity)
    })
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn spawn_worker(format: crate::OutputFormat, redact: Option<crate::RedactConfig>, sink: ConsoleSink, capacity: usize) -> WorkerHandle {
    WorkerHandle::spawn("cordis-console-log", capacity, sink, move |s, msg, scratch| s.write_record(format, redact.as_ref(), msg, scratch), ConsoleSink::flush)
      .unwrap_or_else(|e| WorkerHandle::disconnected(format!("failed to spawn console logger worker: {e}")))
  }
}
impl Exporter for ConsoleExporter {
  fn config(&self) -> ExporterConfig {
    self.config.clone()
  }
  fn export(&self, msg: &Message) -> Result<(), String> {
    #[cfg(not(target_arch = "wasm32"))]
    {
      self.worker().enqueue(Arc::new(msg.clone()))
    }
    #[cfg(target_arch = "wasm32")]
    {
      let mut scratch = Vec::new();
      crate::encode_record_into(self.config.format, self.config.redact.as_ref(), msg, &mut scratch)
    }
  }
  fn export_shared(&self, msg: &Arc<Message>) -> Result<(), String> {
    #[cfg(not(target_arch = "wasm32"))]
    {
      self.worker().enqueue(Arc::clone(msg))
    }
    #[cfg(target_arch = "wasm32")]
    {
      let mut scratch = Vec::new();
      crate::encode_record_into(self.config.format, self.config.redact.as_ref(), msg, &mut scratch)
    }
  }
  fn flush(&self) {
    #[cfg(not(target_arch = "wasm32"))]
    if let Some(worker) = self.worker.get() {
      worker.flush();
    }
  }
}
