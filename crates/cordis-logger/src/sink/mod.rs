use std::fmt;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::atomic::{AtomicBool, AtomicU8};
use std::sync::{
  Arc, Mutex,
  atomic::{AtomicU64, Ordering},
};

#[cfg(target_arch = "wasm32")]
use crate::format::{EncodeScratch, encode_record_into};
use crate::format::{FormatOptions, JsonFormatOptions, OutputFormat, TimestampFormat};
#[cfg(not(target_arch = "wasm32"))]
use crate::format::{format_ymd, with_encoded_record};
use crate::level::{LogLevelFilter, LoggerLevel, LoggerType};
use crate::message::Message;
use cordis_core::lock::lock;
use serde::{Deserialize, Serialize};
pub const DEFAULT_QUEUE_CAPACITY: usize = 4_096;
pub const DEFAULT_QUEUE_MAX_BYTES: usize = 4 * 1024 * 1024;
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum BackpressureMode {
  #[default]
  Lossy,
  Block,
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum ConsoleStream {
  #[default]
  Split,
  Stderr,
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RotationPolicy {
  #[default]
  None,
  Daily,
  Hourly,
  Minutely,
  Size(u64),
  DailyOrSize(u64),
  HourlyOrSize(u64),
  MinutelyOrSize(u64),
}
impl RotationPolicy {
  const UNITS: [(&str, u64); 3] = [("gb", 1024 * 1024 * 1024), ("mb", 1024 * 1024), ("kb", 1024)];
  const PLAIN: [Self; 4] = [Self::None, Self::Daily, Self::Hourly, Self::Minutely];
  const SIZED: [fn(u64) -> Self; 4] = [Self::Size, Self::DailyOrSize, Self::HourlyOrSize, Self::MinutelyOrSize];
  const fn parts(self) -> (&'static str, u64, Option<u64>) {
    match self {
      Self::None => ("none", 0, None),
      Self::Daily => ("daily", 86_400_000, None),
      Self::Hourly => ("hourly", 3_600_000, None),
      Self::Minutely => ("minutely", 60_000, None),
      Self::Size(n) => ("size", 0, Some(n)),
      Self::DailyOrSize(n) => ("daily-or-size", 86_400_000, Some(n)),
      Self::HourlyOrSize(n) => ("hourly-or-size", 3_600_000, Some(n)),
      Self::MinutelyOrSize(n) => ("minutely-or-size", 60_000, Some(n)),
    }
  }
  pub fn parse(raw: &str) -> Result<Self, String> {
    let (err, t) = (|| format!("invalid log rotation policy \"{raw}\""), raw.trim());
    if let Some(p) = Self::PLAIN.into_iter().find(|p| t.eq_ignore_ascii_case(p.parts().0)) {
      return Ok(p);
    }
    let (pfx, s) = t.split_once(':').map(|(a, b)| (a, b.trim())).ok_or_else(err)?;
    let split = s.bytes().position(|b| !b.is_ascii_digit()).unwrap_or(s.len());
    let (n, u) = (s[..split].parse::<u64>().map_err(|_| err())?, s[split..].trim());
    let mult = if u.is_empty() || u.eq_ignore_ascii_case("b") { 1 } else { Self::UNITS.iter().find_map(|&(k, m)| u.eq_ignore_ascii_case(k).then_some(m)).ok_or_else(err)? };
    let b = n.checked_mul(mult).filter(|&b| b > 0).ok_or_else(err)?;
    Self::SIZED.into_iter().map(|ctor| ctor(b)).find(|p| pfx.eq_ignore_ascii_case(p.parts().0)).ok_or_else(err)
  }
}
impl std::str::FromStr for RotationPolicy {
  type Err = String;
  fn from_str(s: &str) -> Result<Self, Self::Err> {
    Self::parse(s)
  }
}
impl fmt::Display for RotationPolicy {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let (pfx, _, Some(n)) = self.parts() else { return f.write_str(self.parts().0) };
    if let Some((u, d)) = Self::UNITS.into_iter().find(|&(_, d)| n > 0 && n.is_multiple_of(d)) { write!(f, "{pfx}:{}{u}", n / d) } else { write!(f, "{pfx}:{n}b") }
  }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExporterConfig {
  pub levels: Option<LogLevelFilter>,
  pub format: OutputFormat,
  pub timestamps: bool,
  pub timestamp_format: TimestampFormat,
  pub ansi: bool,
  pub span_list: bool,
  pub file: bool,
  pub line_number: bool,
  pub thread_ids: bool,
  pub thread_names: bool,
  pub stacktrace_level: LoggerLevel,
  pub json: JsonFormatOptions,
  pub stream: ConsoleStream,
  pub queue_capacity: usize,
  pub queue_max_bytes: usize,
  pub backpressure: BackpressureMode,
}
impl Default for ExporterConfig {
  fn default() -> Self {
    Self {
      levels: None,
      format: OutputFormat::Pretty,
      timestamps: true,
      timestamp_format: TimestampFormat::Iso8601,
      ansi: false,
      span_list: true,
      file: false,
      line_number: false,
      thread_ids: false,
      thread_names: false,
      stacktrace_level: LoggerLevel::Off,
      json: JsonFormatOptions::CORDIS,
      stream: ConsoleStream::Split,
      queue_capacity: DEFAULT_QUEUE_CAPACITY,
      queue_max_bytes: DEFAULT_QUEUE_MAX_BYTES,
      backpressure: BackpressureMode::Lossy,
    }
  }
}
macro_rules! builder_setters {
  ($($fn_name:ident($field:ident: $ty:ty)),+ $(,)?) => {
    $(
      pub fn $fn_name(mut self, $field: $ty) -> Self {
        self.$field = $field;
        self
      }
    )+
  };
}
macro_rules! impl_exporter_boilerplate {
  ($ty:ty) => {
    impl $ty {
      pub fn last_error(&self) -> Option<String> {
        self.last_error.get()
      }
      pub fn dropped_count(&self) -> u64 {
        self.backend.dropped_count()
      }
      pub fn shutdown(&self) {
        self.backend.sync(true);
      }
    }
    impl Exporter for $ty {
      fn config(&self) -> ExporterConfig {
        self.config.clone()
      }
      fn export(&self, msg: &Message) -> Result<(), String> {
        self.write_record(&Arc::new(msg.clone()), &self.config)
      }
      fn export_shared(&self, msg: &Arc<Message>) -> Result<(), String> {
        self.write_record(msg, &self.config)
      }
      fn export_with_config(&self, msg: &Arc<Message>, cfg: &ExporterConfig) -> Result<(), String> {
        self.write_record(msg, cfg)
      }
      fn flush(&self) {
        self.backend.sync(false);
      }
      fn dropped_count(&self) -> u64 {
        self.backend.dropped_count()
      }
      fn update_queue_limits(&self, queue_capacity: usize, queue_max_bytes: usize) -> Result<(), &'static str> {
        self.backend.update_queue_limits(queue_capacity, queue_max_bytes)
      }
    }
    impl Drop for $ty {
      fn drop(&mut self) {
        self.backend.sync(true);
      }
    }
  };
}
pub(crate) use cordis_core::CachePadded;
impl ExporterConfig {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn with_default_level(mut self, level: u8) -> Self {
    self.levels.get_or_insert_default().set_default_level(Some(level));
    self
  }
  pub fn set_level_filter(&mut self, filter: &LogLevelFilter) {
    self.levels = (!filter.is_empty()).then(|| filter.clone());
  }
  builder_setters!(
    with_format(format: OutputFormat),
    with_timestamps(timestamps: bool),
    with_timestamp_format(timestamp_format: TimestampFormat),
    with_ansi(ansi: bool),
    with_span_list(span_list: bool),
    with_file(file: bool),
    with_line_number(line_number: bool),
    with_thread_ids(thread_ids: bool),
    with_thread_names(thread_names: bool),
    with_stacktrace_level(stacktrace_level: LoggerLevel),
    with_json_options(json: JsonFormatOptions),
    with_stream(stream: ConsoleStream),
    with_queue_capacity(queue_capacity: usize),
    with_queue_max_bytes(queue_max_bytes: usize),
    with_backpressure(backpressure: BackpressureMode),
  );
  pub const fn validate(&self) -> Result<(), &'static str> {
    if matches!(self.format, OutputFormat::Json) {
      #[cfg(feature = "json")]
      {
        self.json.validate()
      }
      #[cfg(not(feature = "json"))]
      {
        Err("json output format requires the `json` feature")
      }
    } else {
      Ok(())
    }
  }
  #[inline]
  pub fn effective_level(&self, name: &str, fallback: Option<u8>) -> u8 {
    self.levels.as_ref().and_then(|f| f.effective_level(name)).or(fallback).unwrap_or(LoggerLevel::Info.as_u8())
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
  fn dropped_count(&self) -> u64 {
    0
  }
  fn update_queue_limits(&self, _queue_capacity: usize, _queue_max_bytes: usize) -> Result<(), &'static str> {
    Err("exporter does not support runtime queue limit updates")
  }
}
const STATIC_ERRS: [&str; 6] = [
  "console exporter queue full; record dropped", "console exporter worker disconnected", "file exporter queue full; record dropped", "file exporter worker disconnected",
  "writer exporter queue full; record dropped", "writer exporter worker disconnected",
];
#[derive(Default)]
struct ErrorSlot {
  state: CachePadded<AtomicU64>,
  err: Mutex<Option<String>>,
}
impl ErrorSlot {
  #[cold]
  fn bump_odd(&self, kind: u8) {
    let _ = self.state.0.try_update(Ordering::AcqRel, Ordering::Acquire, |st| {
      let ep = (st >> 32) as u32;
      Some((u64::from(ep.wrapping_add(1 + (ep & 1))) << 32) | u64::from(kind))
    });
  }
  fn get(&self) -> Option<String> {
    let dec = |st: u64| (((st >> 32) & 1) != 0).then(|| (st as u8 as usize).checked_sub(1).and_then(|i| STATIC_ERRS.get(i)).map(|&s| s.to_owned()));
    dec(self.state.0.load(Ordering::Acquire))?.or_else(|| {
      let g = lock(&self.err);
      dec(self.state.0.load(Ordering::Acquire))?.or_else(|| g.clone())
    })
  }
  #[cold]
  fn set_err(&self, err: String) {
    *lock(&self.err) = Some(err);
    self.bump_odd(0);
  }
  #[cold]
  fn clear_locked(&self, expected: Option<u32>) {
    let (mut g, cur) = (lock(&self.err), self.state.0.load(Ordering::Acquire));
    let ep = (cur >> 32) as u32;
    if expected.map_or((ep & 1) != 0, |e| ep == e) && self.state.0.compare_exchange(cur, u64::from(ep.wrapping_add(1)) << 32, Ordering::AcqRel, Ordering::Relaxed).is_ok() && (cur as u8) == 0 {
      *g = None;
    }
  }
  #[inline]
  fn clear(&self) {
    if ((self.state.0.load(Ordering::Acquire) >> 32) & 1) != 0 {
      self.clear_locked(None);
    }
  }
  #[inline]
  #[cfg(not(target_arch = "wasm32"))]
  fn clear_if_epoch(&self, expected: u32) {
    if (expected & 1) != 0 && (self.state.0.load(Ordering::Relaxed) >> 32) as u32 == expected {
      self.clear_locked(Some(expected));
    }
  }
  #[cfg(target_arch = "wasm32")]
  fn set(&self, err: Option<String>) {
    if let Some(e) = err { self.set_err(e) } else { self.clear() }
  }
}

#[cfg(target_arch = "wasm32")]
mod backend {
  use super::*;
  use std::io::{self, Write};
  pub(super) enum ConsoleBackend {
    Stdio(Mutex<EncodeScratch>),
    Writer(Mutex<(EncodeScratch, Option<Box<dyn Write + Send>>)>),
  }
  impl ConsoleBackend {
    pub(super) fn stdio(_: usize, _: usize, _: &Arc<ErrorSlot>) -> Self {
      Self::Stdio(Mutex::new(EncodeScratch::new(256)))
    }
    pub(super) fn shared_stdio() -> Self {
      Self::Stdio(Mutex::new(EncodeScratch::new(256)))
    }
    pub(super) fn writer(_: usize, _: usize, writer: Box<dyn Write + Send>, _: &Arc<ErrorSlot>) -> Self {
      Self::Writer(Mutex::new((EncodeScratch::new(256), Some(writer))))
    }
    pub(super) fn send(&self, msg: &Arc<Message>, opts: FormatOptions, _: BackpressureMode, is_stderr: bool, last_error: &Arc<ErrorSlot>) -> Result<(), String> {
      let res = match self {
        Self::Stdio(m) => {
          let mut s = lock(m);
          encode_record_into(opts, msg, &mut s).and_then(|()| (if is_stderr { io::stderr().write_all(s.as_bytes()) } else { io::stdout().write_all(s.as_bytes()) }).map_err(|e| e.to_string()))
        }
        Self::Writer(m) => {
          let mut g = lock(m);
          let (s, w) = &mut *g;
          let Some(w) = w.as_mut() else {
            last_error.bump_odd(6);
            return Err(STATIC_ERRS[5].to_owned());
          };
          encode_record_into(opts, msg, s).and_then(|()| w.write_all(s.as_bytes()).map_err(|e| e.to_string()))
        }
      };
      last_error.set(res.as_ref().err().cloned());
      res
    }
    pub(super) fn dropped_count(&self) -> u64 {
      0
    }
    pub(super) fn update_queue_limits(&self, _: usize, _: usize) -> Result<(), &'static str> {
      Err("exporter does not support runtime queue limit updates")
    }
    pub(super) fn sync(&self, close: bool) {
      match self {
        Self::Stdio(_) => {
          let _ = (io::stdout().flush(), io::stderr().flush());
        }
        Self::Writer(m) => {
          let mut g = lock(m);
          if let Some(w) = g.1.as_mut() {
            let _ = w.flush();
          }
          if close {
            g.1 = None;
          }
        }
      }
    }
  }
}
#[cfg(not(target_arch = "wasm32"))]
mod file;
#[cfg(not(target_arch = "wasm32"))]
mod gzip;
#[cfg(not(target_arch = "wasm32"))]
mod native;
#[cfg(not(target_arch = "wasm32"))]
pub use file::{FileExporter, FileExporterConfig};
#[cfg(not(target_arch = "wasm32"))]
use native as backend;
fn prepare_config(mut config: ExporterConfig) -> Result<(ExporterConfig, Arc<ErrorSlot>), &'static str> {
  config.validate()?;
  config.queue_capacity = if config.queue_capacity == 0 { DEFAULT_QUEUE_CAPACITY } else { config.queue_capacity };
  config.queue_max_bytes = if config.queue_max_bytes == 0 { DEFAULT_QUEUE_MAX_BYTES } else { config.queue_max_bytes };
  Ok((config, Arc::default()))
}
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
  pub fn try_with_config(config: ExporterConfig) -> Result<Self, &'static str> {
    let (config, last_error) = prepare_config(config)?;
    let backend = backend::ConsoleBackend::stdio(config.queue_capacity, config.queue_max_bytes, &last_error);
    Ok(Self { config, backend, last_error })
  }
  pub fn with_config(config: ExporterConfig) -> Self {
    Self::try_with_config(config).unwrap_or_else(|err| panic!("invalid console exporter config: {err}"))
  }
  pub fn shared() -> Self {
    Self::shared_with_config(ExporterConfig::default())
  }
  pub fn try_shared_with_config(config: ExporterConfig) -> Result<Self, &'static str> {
    let (config, last_error) = prepare_config(config)?;
    if config.queue_capacity != DEFAULT_QUEUE_CAPACITY || config.queue_max_bytes != DEFAULT_QUEUE_MAX_BYTES {
      return Err("shared console exporter requires default queue limits");
    }
    Ok(Self { config, backend: backend::ConsoleBackend::shared_stdio(), last_error })
  }
  pub fn shared_with_config(config: ExporterConfig) -> Self {
    Self::try_shared_with_config(config).unwrap_or_else(|err| panic!("invalid shared console exporter config: {err}"))
  }
  fn write_record(&self, msg: &Arc<Message>, cfg: &ExporterConfig) -> Result<(), String> {
    let is_stderr = matches!(cfg.stream, ConsoleStream::Stderr) || matches!(msg.kind, LoggerType::Error | LoggerType::Warn);
    self.backend.send(msg, FormatOptions::from_config(cfg), cfg.backpressure, is_stderr, &self.last_error)
  }
}
impl_exporter_boilerplate!(ConsoleExporter);

/// Exporter that routes formatted log records to any custom `std::io::Write + Send + 'static` sink.
pub struct WriterExporter {
  config: ExporterConfig,
  backend: backend::ConsoleBackend,
  last_error: Arc<ErrorSlot>,
}
impl WriterExporter {
  pub fn new<W: std::io::Write + Send + 'static>(writer: W) -> Self {
    Self::with_config(writer, ExporterConfig::default())
  }
  pub fn try_with_config<W: std::io::Write + Send + 'static>(writer: W, config: ExporterConfig) -> Result<Self, &'static str> {
    let (config, last_error) = prepare_config(config)?;
    let backend = backend::ConsoleBackend::writer(config.queue_capacity, config.queue_max_bytes, Box::new(writer), &last_error);
    Ok(Self { config, backend, last_error })
  }
  pub fn with_config<W: std::io::Write + Send + 'static>(writer: W, config: ExporterConfig) -> Self {
    Self::try_with_config(writer, config).unwrap_or_else(|err| panic!("invalid writer exporter config: {err}"))
  }
  fn write_record(&self, msg: &Arc<Message>, cfg: &ExporterConfig) -> Result<(), String> {
    self.backend.send(msg, FormatOptions::from_config(cfg), cfg.backpressure, false, &self.last_error)
  }
}
impl_exporter_boilerplate!(WriterExporter);
