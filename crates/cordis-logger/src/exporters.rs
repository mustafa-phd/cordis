#[cfg(not(target_arch = "wasm32"))]
use std::collections::BTreeMap;
#[cfg(not(target_arch = "wasm32"))]
use std::fs::{self, File, OpenOptions};
#[cfg(not(target_arch = "wasm32"))]
use std::io::{self, BufWriter, Write};
#[cfg(not(target_arch = "wasm32"))]
use std::path::{Path, PathBuf};
use std::sync::Arc;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
#[cfg(not(target_arch = "wasm32"))]
use std::sync::{Mutex, mpsc};
#[cfg(not(target_arch = "wasm32"))]
use std::thread::{self, JoinHandle};

#[cfg(not(target_arch = "wasm32"))]
use serde::{Deserialize, Serialize};

use crate::{Exporter, ExporterConfig, Message, encode_record};
#[cfg(not(target_arch = "wasm32"))]
use crate::{LogValue, LoggerLevel, LoggerType, OutputFormat, lock, now_ms};

pub const DEFAULT_QUEUE_CAPACITY: usize = 1_024;

#[cfg(not(target_arch = "wasm32"))]
const CONSOLE_BUF_CAPACITY: usize = 8 * 1024;

#[cfg(not(target_arch = "wasm32"))]
enum WorkerCmd {
  Record(Arc<Message>),
  Flush(mpsc::SyncSender<()>),
  Shutdown(mpsc::SyncSender<()>),
}

#[cfg(not(target_arch = "wasm32"))]
struct WorkerHandle {
  tx: Option<mpsc::SyncSender<WorkerCmd>>,
  closed: AtomicBool,
  worker: Mutex<Option<JoinHandle<()>>>,
  pending_dropped: Arc<AtomicU64>,
  total_dropped: Arc<AtomicU64>,
  error_latched: Arc<AtomicBool>,
  last_error: Arc<Mutex<Option<String>>>,
}

#[cfg(not(target_arch = "wasm32"))]
impl WorkerHandle {
  fn spawn<S, FRecord, FFlush>(thread_name: &str, capacity: usize, mut sink: S, mut on_record: FRecord, mut on_flush: FFlush) -> io::Result<Self>
  where
    S: Send + 'static,
    FRecord: FnMut(&mut S, &Message) -> Result<(), String> + Send + 'static,
    FFlush: FnMut(&mut S) -> Result<(), String> + Send + 'static,
  {
    let (tx, rx) = mpsc::sync_channel::<WorkerCmd>(capacity.max(1));
    let pending_dropped = Arc::new(AtomicU64::new(0));
    let total_dropped = Arc::new(AtomicU64::new(0));
    let error_latched = Arc::new(AtomicBool::new(false));
    let last_error = Arc::new(Mutex::new(None::<String>));

    let worker_pending = Arc::clone(&pending_dropped);
    let worker_has_err = Arc::clone(&error_latched);
    let worker_err = Arc::clone(&last_error);

    let handle = thread::Builder::new().name(thread_name.to_owned()).spawn(move || {
      let mut had_error = false;
      let latch_error = |err: String, worker_err: &Arc<Mutex<Option<String>>>, worker_has_err: &Arc<AtomicBool>, had_error: &mut bool| {
        *lock(worker_err) = Some(err);
        worker_has_err.store(true, Ordering::Release);
        *had_error = true;
      };
      let report_drops = |sink: &mut S, on_record: &mut FRecord, worker_err: &Arc<Mutex<Option<String>>>, worker_has_err: &Arc<AtomicBool>, had_error: &mut bool| {
        let dropped = worker_pending.swap(0, Ordering::AcqRel);
        if dropped > 0 {
          let notice = dropped_notice_message(dropped);
          if let Err(err) = on_record(sink, &notice) {
            latch_error(err, worker_err, worker_has_err, had_error);
          }
        }
      };

      while let Ok(cmd) = rx.recv() {
        match cmd {
          WorkerCmd::Record(msg) => {
            report_drops(&mut sink, &mut on_record, &worker_err, &worker_has_err, &mut had_error);
            match on_record(&mut sink, &msg) {
              Ok(()) => {
                if had_error {
                  *lock(&worker_err) = None;
                  worker_has_err.store(false, Ordering::Release);
                  had_error = false;
                }
              }
              Err(err) => latch_error(err, &worker_err, &worker_has_err, &mut had_error),
            }
          }
          WorkerCmd::Flush(ack) => {
            report_drops(&mut sink, &mut on_record, &worker_err, &worker_has_err, &mut had_error);
            if let Err(err) = on_flush(&mut sink) {
              latch_error(err, &worker_err, &worker_has_err, &mut had_error);
            }
            let _ = ack.send(());
          }
          WorkerCmd::Shutdown(ack) => {
            report_drops(&mut sink, &mut on_record, &worker_err, &worker_has_err, &mut had_error);
            if let Err(err) = on_flush(&mut sink) {
              latch_error(err, &worker_err, &worker_has_err, &mut had_error);
            }
            let _ = ack.send(());
            break;
          }
        }
      }
      report_drops(&mut sink, &mut on_record, &worker_err, &worker_has_err, &mut had_error);
      if let Err(err) = on_flush(&mut sink) {
        latch_error(err, &worker_err, &worker_has_err, &mut had_error);
      }
    })?;

    Ok(Self { tx: Some(tx), closed: AtomicBool::new(false), worker: Mutex::new(Some(handle)), pending_dropped, total_dropped, error_latched, last_error })
  }

  fn disconnected(err: String) -> Self {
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

  fn enqueue(&self, msg: Arc<Message>) -> Result<(), String> {
    if self.closed.load(Ordering::Acquire) {
      return Err("logger worker unavailable".to_owned());
    }
    let Some(tx) = self.tx.as_ref() else {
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
    if let Some(err) = latched {
      return Err(err);
    }
    Ok(())
  }

  fn flush(&self) {
    if self.closed.load(Ordering::Acquire) {
      return;
    }
    let Some(tx) = self.tx.as_ref() else {
      return;
    };
    let (ack_tx, ack_rx) = mpsc::sync_channel::<()>(1);
    if tx.send(WorkerCmd::Flush(ack_tx)).is_ok() {
      let _ = ack_rx.recv();
    }
  }

  fn shutdown(&self) {
    if !self.closed.swap(true, Ordering::AcqRel)
      && let Some(tx) = self.tx.as_ref()
    {
      let (ack_tx, ack_rx) = mpsc::sync_channel::<()>(1);
      if tx.send(WorkerCmd::Shutdown(ack_tx)).is_ok() {
        let _ = ack_rx.recv();
      }
    }
    if let Some(handle) = lock(&self.worker).take() {
      let _ = handle.join();
    }
  }

  fn dropped_count(&self) -> u64 {
    self.total_dropped.load(Ordering::Acquire)
  }

  fn last_error(&self) -> Option<String> {
    lock(&self.last_error).clone()
  }
}

#[cfg(not(target_arch = "wasm32"))]
impl Drop for WorkerHandle {
  fn drop(&mut self) {
    self.shutdown();
  }
}

#[cfg(not(target_arch = "wasm32"))]
fn dropped_notice_message(dropped: u64) -> Message {
  Message {
    sn: 0,
    ts: now_ms(),
    name: Arc::from("logger"),
    kind: LoggerType::Warn,
    level: LoggerLevel::Warn.as_u8(),
    args: vec![LogValue::String(format!("dropped {dropped} log records due to full queue"))],
    fiber: None,
    bindings: Arc::new(BTreeMap::from([("dropped".to_owned(), LogValue::Uint(dropped))])),
  }
}

#[cfg(not(target_arch = "wasm32"))]
enum ConsoleSink {
  Stdio { stdout: BufWriter<io::Stdout>, stderr: BufWriter<io::Stderr> },
  Custom(BufWriter<Box<dyn Write + Send>>),
}

#[cfg(not(target_arch = "wasm32"))]
impl ConsoleSink {
  fn write_record(&mut self, format: OutputFormat, msg: &Message) -> Result<(), String> {
    let bytes = encode_record(format, msg)?;
    let immediate = matches!(msg.kind, LoggerType::Error | LoggerType::Warn);
    let wr = |w: &mut dyn Write| -> io::Result<()> {
      w.write_all(&bytes)?;
      if immediate {
        w.flush()?;
      }
      Ok(())
    };
    let r = match self {
      Self::Stdio { stdout, stderr } => {
        if immediate {
          wr(stderr)
        } else {
          wr(stdout)
        }
      }
      Self::Custom(writer) => wr(writer),
    };
    r.map_err(|e| e.to_string())
  }

  fn flush(&mut self) -> Result<(), String> {
    match self {
      Self::Stdio { stdout, stderr } => {
        let r1 = stdout.flush();
        let r2 = stderr.flush();
        r1.and(r2).map_err(|e| e.to_string())
      }
      Self::Custom(writer) => writer.flush().map_err(|e| e.to_string()),
    }
  }
}

pub struct ConsoleExporter {
  config: ExporterConfig,
  #[cfg(not(target_arch = "wasm32"))]
  worker: WorkerHandle,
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
    #[cfg(not(target_arch = "wasm32"))]
    let worker = Self::spawn_worker(
      config.format,
      ConsoleSink::Stdio { stdout: BufWriter::with_capacity(CONSOLE_BUF_CAPACITY, io::stdout()), stderr: BufWriter::with_capacity(CONSOLE_BUF_CAPACITY, io::stderr()) },
      DEFAULT_QUEUE_CAPACITY,
    );
    Self {
      config,
      #[cfg(not(target_arch = "wasm32"))]
      worker,
    }
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn with_writer<W: Write + Send + 'static>(config: ExporterConfig, writer: W) -> Self {
    Self::with_writer_and_capacity(config, writer, DEFAULT_QUEUE_CAPACITY)
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn with_writer_and_capacity<W: Write + Send + 'static>(config: ExporterConfig, writer: W, capacity: usize) -> Self {
    let worker = Self::spawn_worker(config.format, ConsoleSink::Custom(BufWriter::with_capacity(CONSOLE_BUF_CAPACITY, Box::new(writer))), capacity);
    Self { config, worker }
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn dropped_count(&self) -> u64 {
    self.worker.dropped_count()
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn last_error(&self) -> Option<String> {
    self.worker.last_error()
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn spawn_worker(format: OutputFormat, sink: ConsoleSink, capacity: usize) -> WorkerHandle {
    WorkerHandle::spawn("cordis-console-log", capacity, sink, move |s, msg| s.write_record(format, msg), ConsoleSink::flush)
      .unwrap_or_else(|e| WorkerHandle::disconnected(format!("failed to spawn console logger worker: {e}")))
  }
}
#[cfg(not(target_arch = "wasm32"))]
impl Drop for ConsoleExporter {
  fn drop(&mut self) {
    self.worker.shutdown();
  }
}
impl Exporter for ConsoleExporter {
  fn config(&self) -> ExporterConfig {
    self.config.clone()
  }
  fn export(&self, msg: &Message) -> Result<(), String> {
    #[cfg(not(target_arch = "wasm32"))]
    {
      self.worker.enqueue(Arc::new(msg.clone()))
    }
    #[cfg(target_arch = "wasm32")]
    {
      let _ = encode_record(self.config.format, msg)?;
      Ok(())
    }
  }
  fn export_shared(&self, msg: &Arc<Message>) -> Result<(), String> {
    #[cfg(not(target_arch = "wasm32"))]
    {
      self.worker.enqueue(Arc::clone(msg))
    }
    #[cfg(target_arch = "wasm32")]
    {
      let _ = encode_record(self.config.format, msg)?;
      Ok(())
    }
  }
  fn flush(&self) {
    #[cfg(not(target_arch = "wasm32"))]
    self.worker.flush();
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RotationPolicy {
  #[default]
  None,
  Daily,
  Size(u64),
  DailyOrSize(u64),
}

#[cfg(not(target_arch = "wasm32"))]
fn parse_byte_size(input: &str) -> Option<u64> {
  let trimmed = input.trim();
  let bytes = trimmed.as_bytes();
  if bytes.is_empty() || bytes[0] == b'-' {
    return None;
  }
  let (mut i, mut count) = (0usize, 0u64);
  while i < bytes.len() && bytes[i].is_ascii_digit() {
    count = count.checked_mul(10)?.checked_add(u64::from(bytes[i] - b'0'))?;
    i += 1;
  }
  if i == 0 {
    return None;
  }
  while i < bytes.len() && bytes[i].is_ascii_whitespace() {
    i += 1;
  }
  let mult: u64 = match trimmed[i..].to_ascii_lowercase().as_str() {
    "" | "b" => 1,
    "kb" | "kib" => 1 << 10,
    "mb" | "mib" => 1 << 20,
    "gb" | "gib" => 1 << 30,
    "tb" | "tib" => 1 << 40,
    _ => return None,
  };
  count.checked_mul(mult)
}

#[cfg(not(target_arch = "wasm32"))]
impl RotationPolicy {
  pub fn parse(raw: &str) -> Result<Self, String> {
    let err = || format!("invalid log rotation policy \"{raw}\"");
    match raw.trim().to_ascii_lowercase().as_str() {
      "none" => Ok(Self::None),
      "daily" => Ok(Self::Daily),
      t => {
        let (p, s) = t.split_once(':').map(|(a, b)| (a, b.trim())).ok_or_else(err)?;
        let b = parse_byte_size(s).ok_or_else(err)?;
        let u = s.trim_start_matches(|c: char| c.is_ascii_digit()).trim();
        let ok = b > 0 && matches!(u, "" | "b" | "kb" | "mb" | "gb");
        match p {
          "size" if ok => Ok(Self::Size(b)),
          "daily-or-size" if ok => Ok(Self::DailyOrSize(b)),
          _ => Err(err()),
        }
      }
    }
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone, Default)]
pub struct FileExporterConfig {
  pub path: PathBuf,
  pub rotation: RotationPolicy,
  pub max_files: Option<usize>,
  pub exporter: ExporterConfig,
}
#[cfg(not(target_arch = "wasm32"))]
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

#[cfg(not(target_arch = "wasm32"))]
fn open_log_file_nofollow(path: &Path) -> io::Result<(File, fs::Metadata)> {
  let mut opts = OpenOptions::new();
  opts.create(true).append(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt as _;
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
  }
  let file = opts.open(path)?;
  let meta = file.metadata()?;
  if !meta.is_file() {
    return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("log path {} is not a regular file", path.display())));
  }
  Ok((file, meta))
}

#[cfg(not(target_arch = "wasm32"))]
fn parse_rotated_archive(base_name: &str, file_name: &str) -> Option<(u64, u64)> {
  let rest = file_name.strip_prefix(base_name)?.strip_prefix('.')?;
  let (day_s, seq_s) = rest.split_once('.')?;
  if day_s.is_empty() || seq_s.is_empty() || !day_s.bytes().all(|b| b.is_ascii_digit()) || !seq_s.bytes().all(|b| b.is_ascii_digit()) {
    return None;
  }
  let day = day_s.parse::<u64>().ok()?;
  let seq = seq_s.parse::<u64>().ok()?;
  Some((day, seq))
}

#[cfg(not(target_arch = "wasm32"))]
fn max_rotated_seq_for_day(path: &Path, target_day: u64) -> u64 {
  let dir = path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
  let Ok(entries) = fs::read_dir(dir) else {
    return 0;
  };
  let name = path.file_name().unwrap_or_default().to_string_lossy();
  entries.flatten().filter_map(|e| e.file_name().to_str().and_then(|f| parse_rotated_archive(&name, f))).filter(|&(day, _)| day == target_day).map(|(_, seq)| seq).max().unwrap_or(0)
}

#[cfg(not(target_arch = "wasm32"))]
struct FileSink {
  config: FileExporterConfig,
  writer: BufWriter<File>,
  size: u64,
  active_day: u64,
  seq: u64,
}

#[cfg(not(target_arch = "wasm32"))]
impl FileSink {
  fn write_record(&mut self, msg: &Message) -> Result<(), String> {
    let bytes = encode_record(self.config.exporter.format, msg)?;
    let rotated = self.maybe_rotate(msg.ts, bytes.len()).map_err(|e| e.to_string())?;
    self.writer.write_all(&bytes).map_err(|e| e.to_string())?;
    self.size = self.size.saturating_add(bytes.len() as u64);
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
      Ok(meta) if !meta.is_file() => {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("log path {} is not a regular file", p.display())));
      }
      Ok(_) => {
        let name = p.file_name().unwrap_or_default().to_string_lossy();
        let target = loop {
          let candidate = p.with_file_name(format!("{name}.{archive_day}.{next_seq}"));
          match fs::symlink_metadata(&candidate) {
            Ok(_) => {
              next_seq = next_seq.checked_add(1).ok_or_else(|| io::Error::other("rotation sequence overflow"))?;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => break candidate,
            Err(e) => return Err(e),
          }
        };
        match fs::rename(p, &target) {
          Ok(()) => {}
          Err(e) if e.kind() == io::ErrorKind::NotFound => {}
          Err(e) => return Err(e),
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
    let Some(dir) = p.parent() else { return };
    let dir = if dir.as_os_str().is_empty() { Path::new(".") } else { dir };
    let Ok(entries) = fs::read_dir(dir) else {
      return;
    };
    let name = p.file_name().unwrap_or_default().to_string_lossy();
    let mut rot: Vec<((u64, u64), PathBuf)> = entries
      .flatten()
      .filter_map(|e| {
        let key = e.file_name().to_str().and_then(|f| parse_rotated_archive(&name, f))?;
        let path = e.path();
        if !fs::symlink_metadata(&path).is_ok_and(|meta| meta.file_type().is_file()) {
          return None;
        }
        Some((key, path))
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

#[cfg(not(target_arch = "wasm32"))]
pub struct FileExporter {
  config: ExporterConfig,
  worker: WorkerHandle,
}

#[cfg(not(target_arch = "wasm32"))]
impl FileExporter {
  pub fn new(config: FileExporterConfig) -> io::Result<Self> {
    Self::with_queue_capacity(config, DEFAULT_QUEUE_CAPACITY)
  }

  pub fn with_queue_capacity(config: FileExporterConfig, capacity: usize) -> io::Result<Self> {
    if let Some(p) = config.path.parent().filter(|p| !p.as_os_str().is_empty()) {
      fs::create_dir_all(p)?;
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

#[cfg(not(target_arch = "wasm32"))]
impl Drop for FileExporter {
  fn drop(&mut self) {
    self.worker.shutdown();
  }
}

#[cfg(not(target_arch = "wasm32"))]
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
