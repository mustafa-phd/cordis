use serde::{Deserialize, Serialize};
use std::fmt;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TraceLevel {
  #[serde(alias = "Info")]
  Info,
  #[serde(alias = "Warn")]
  Warn,
  #[serde(alias = "Error")]
  Error,
}
impl TraceLevel {
  #[inline]
  pub const fn from_status(status: u16) -> Self {
    if status >= 500 {
      Self::Error
    } else if status >= 400 {
      Self::Warn
    } else {
      Self::Info
    }
  }
  #[inline]
  pub const fn as_str(self) -> &'static str {
    match self {
      Self::Info => "INFO",
      Self::Warn => "WARN",
      Self::Error => "ERROR",
    }
  }
}
impl fmt::Display for TraceLevel {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(self.as_str())
  }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TracingConfig {
  pub enabled: bool,
  pub skip_paths: Vec<String>,
  pub min_level: TraceLevel,
}
impl Default for TracingConfig {
  fn default() -> Self {
    Self { enabled: true, skip_paths: Vec::new(), min_level: TraceLevel::Info }
  }
}
impl TracingConfig {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn with_enabled(mut self, enabled: bool) -> Self {
    (self.enabled = enabled, self).1
  }
  pub fn with_skip_paths<I: IntoIterator<Item = S>, S: Into<String>>(mut self, paths: I) -> Self {
    (self.skip_paths = paths.into_iter().map(Into::into).collect(), self).1
  }
  pub fn with_min_level(mut self, min_level: TraceLevel) -> Self {
    (self.min_level = min_level, self).1
  }
}
pub(super) fn config_schema() -> cordis_spec::SchemaType {
  use cordis_spec::SchemaType;
  SchemaType::object()
    .field("enabled", SchemaType::boolean(), false)
    .field("skip_paths", super::schema_str_array(), false)
    .field("min_level", SchemaType::one_of(["info", "Info", "warn", "Warn", "error", "Error"]), false)
    .build()
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceRecord {
  pub level: TraceLevel,
  pub method: String,
  pub path: String,
  pub matched_route: Option<String>,
  pub status: u16,
  pub latency: Duration,
  pub request_id: Option<String>,
}
impl TraceRecord {
  #[inline]
  pub fn latency_ms(&self) -> f64 {
    self.latency.as_secs_f64() * 1000.0
  }
}
struct TraceFields<'a> {
  level: TraceLevel,
  method: &'a str,
  path: &'a str,
  matched_route: Option<&'a str>,
  status: u16,
  latency: Duration,
  request_id: Option<&'a str>,
}
const LOGFMT_SAFE: [bool; 256] = {
  let mut t = [false; 256];
  let mut b = 0x21usize;
  while b <= 0x7e {
    t[b] = !matches!(b as u8, b'=' | b'"' | b'\\');
    b += 1;
  }
  t
};

fn write_logfmt_value(f: &mut impl fmt::Write, val: &str) -> fmt::Result {
  let bytes = val.as_bytes();
  if !bytes.is_empty() && bytes.iter().all(|&b| LOGFMT_SAFE[b as usize]) {
    return f.write_str(val);
  }
  f.write_char('"')?;
  let mut start = 0;
  for (i, &b) in bytes.iter().enumerate() {
    let esc = match b {
      b'"' => "\\\"",
      b'\\' => "\\\\",
      b'\n' => "\\n",
      b'\r' => "\\r",
      b'\t' => "\\t",
      0x00..=0x1f | 0x7f => {
        if start < i {
          f.write_str(&val[start..i])?;
        }
        write!(f, "\\u{b:04x}")?;
        start = i + 1;
        continue;
      }
      _ => continue,
    };
    if start < i {
      f.write_str(&val[start..i])?;
    }
    f.write_str(esc)?;
    start = i + 1;
  }
  if start < bytes.len() {
    f.write_str(&val[start..])?;
  }
  f.write_char('"')
}

impl TraceFields<'_> {
  fn write_to(&self, f: &mut impl fmt::Write) -> fmt::Result {
    write!(f, "level={} method=", self.level.as_str())?;
    write_logfmt_value(f, self.method)?;
    f.write_str(" path=")?;
    write_logfmt_value(f, self.path)?;
    if let Some(route) = self.matched_route {
      f.write_str(" route=")?;
      write_logfmt_value(f, route)?;
    }
    write!(f, " status={} latency_ms={:.3}", self.status, self.latency.as_secs_f64() * 1000.0)?;
    if let Some(req_id) = self.request_id {
      f.write_str(" request_id=")?;
      write_logfmt_value(f, req_id)?;
    }
    Ok(())
  }
}
impl fmt::Display for TraceRecord {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    TraceFields {
      level: self.level,
      method: &self.method,
      path: &self.path,
      matched_route: self.matched_route.as_deref(),
      status: self.status,
      latency: self.latency,
      request_id: self.request_id.as_deref(),
    }
    .write_to(f)
  }
}
#[cfg(not(target_arch = "wasm32"))]
mod native {
  use super::{TraceFields, TraceLevel, TraceRecord, TracingConfig};
  use crate::{Request, Res, ResponseInfo, ServerError, ServerHookHandle};
  use cordis_core::{Context, FastBuildHasher};
  use std::collections::HashSet;
  use std::io::{BufWriter, Write};
  use std::sync::atomic::{AtomicU64, Ordering};
  use std::sync::{Arc, Mutex, mpsc};

  const DEFAULT_WRITER_CAPACITY: usize = 4096;
  const WRITER_BUF_CAPACITY: usize = 16 * 1024;

  struct TraceFilter {
    skip_paths: HashSet<Box<str>, FastBuildHasher>,
    min_level: TraceLevel,
  }
  impl TraceFilter {
    fn from_config(cfg: TracingConfig) -> Self {
      Self { skip_paths: cfg.skip_paths.into_iter().map(String::into_boxed_str).collect(), min_level: cfg.min_level }
    }
    #[inline]
    fn match_level(&self, status: u16, path: &str) -> Option<TraceLevel> {
      let level = TraceLevel::from_status(status);
      (level >= self.min_level && (self.skip_paths.is_empty() || !self.skip_paths.contains(path))).then_some(level)
    }
  }

  struct BackgroundWriter {
    tx: Option<mpsc::SyncSender<String>>,
    dropped: Arc<AtomicU64>,
    thread: Mutex<Option<std::thread::JoinHandle<()>>>,
  }
  impl BackgroundWriter {
    fn spawn<W: Write + Send + 'static>(capacity: usize, writer: W) -> Res<Self> {
      let (tx, rx) = mpsc::sync_channel::<String>(capacity.max(1));
      let dropped = Arc::new(AtomicU64::new(0));
      let th = std::thread::Builder::new()
        .name("cordis-tracing".into())
        .spawn(move || {
          let mut out = BufWriter::with_capacity(WRITER_BUF_CAPACITY, writer);
          while let Ok(line) = rx.recv() {
            let _ = out.write_all(line.as_bytes());
            while let Ok(next) = rx.try_recv() {
              let _ = out.write_all(next.as_bytes());
            }
            let _ = out.flush();
          }
          let _ = out.flush();
        })
        .map_err(|e| ServerError::internal(format!("spawn tracing writer thread: {e}")))?;
      Ok(Self { tx: Some(tx), dropped, thread: Mutex::new(Some(th)) })
    }
    #[inline]
    fn send(&self, line: String) {
      if let Some(ref tx) = self.tx
        && tx.try_send(line).is_err()
      {
        self.dropped.fetch_add(1, Ordering::Relaxed);
      }
    }
  }
  impl Drop for BackgroundWriter {
    fn drop(&mut self) {
      drop(self.tx.take());
      if let Some(th) = cordis_core::lock::lock(&self.thread).take()
        && th.thread().id() != std::thread::current().id()
      {
        let _ = th.join();
      }
    }
  }

  pub fn register(ctx: &Context, cfg: TracingConfig) -> Res<Arc<ServerHookHandle>> {
    register_with_writer(ctx, cfg, std::io::stderr(), DEFAULT_WRITER_CAPACITY).map(|(handle, _)| handle)
  }

  fn register_filtered(ctx: &Context, cfg: TracingConfig, on_match: impl Fn(TraceLevel, &Request, &crate::ResponseRef<'_>) + Send + Sync + 'static) -> Res<Arc<ServerHookHandle>> {
    let srv = super::super::get_server(ctx)?;
    bail_if!(!cfg.enabled, Ok(srv.noop_hook_handle()));
    let filter = TraceFilter::from_config(cfg);
    srv.on_response_sync(ctx, move |req, info| {
      if let Some(level) = filter.match_level(info.status(), req.path()) {
        on_match(level, req, info);
      }
    })
  }

  pub fn register_with_writer<W: Write + Send + 'static>(ctx: &Context, cfg: TracingConfig, writer: W, channel_capacity: usize) -> Res<(Arc<ServerHookHandle>, Arc<AtomicU64>)> {
    let srv = super::super::get_server(ctx)?;
    bail_if!(!cfg.enabled, Ok((srv.noop_hook_handle(), Arc::new(AtomicU64::new(0)))));
    let bg = BackgroundWriter::spawn(channel_capacity, writer)?;
    let dropped = Arc::clone(&bg.dropped);
    let handle = register_filtered(ctx, cfg, move |level, req, info| {
      let cap = 72 + req.method().len() + req.path().len() + info.matched_route().map_or(0, |r| 7 + r.len()) + info.request_id().map_or(0, |id| 12 + id.len());
      let mut line = String::with_capacity(cap);
      let _ = TraceFields { level, method: req.method(), path: req.path(), matched_route: info.matched_route(), status: info.status(), latency: info.latency(), request_id: info.request_id() }
        .write_to(&mut line);
      line.push('\n');
      bg.send(line);
    })?;
    Ok((handle, dropped))
  }

  pub fn register_with_sink<F>(ctx: &Context, cfg: TracingConfig, sink: F) -> Res<Arc<ServerHookHandle>>
  where
    F: Fn(TraceRecord, &Request, &ResponseInfo) + Send + Sync + 'static,
  {
    register_filtered(ctx, cfg, move |level, req, info| {
      let record = TraceRecord {
        level,
        method: req.method().to_owned(),
        path: req.path().to_owned(),
        matched_route: info.matched_route().map(str::to_owned),
        status: info.status(),
        latency: info.latency(),
        request_id: info.request_id().map(str::to_owned),
      };
      let owned_info = info.to_owned_info();
      sink(record, req, &owned_info);
    })
  }
}
#[cfg(not(target_arch = "wasm32"))]
pub use native::{register, register_with_sink, register_with_writer};
