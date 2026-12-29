use serde::{Deserialize, Serialize};
use std::fmt;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TraceLevel {
  Info,
  Warn,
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
    self.enabled = enabled;
    self
  }
  pub fn with_skip_paths<I, S>(mut self, paths: I) -> Self
  where
    I: IntoIterator<Item = S>,
    S: Into<String>,
  {
    self.skip_paths = paths.into_iter().map(Into::into).collect();
    self
  }
  pub fn with_min_level(mut self, min_level: TraceLevel) -> Self {
    self.min_level = min_level;
    self
  }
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
impl fmt::Display for TraceRecord {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "level={} method={} path={}", self.level.as_str(), self.method, self.path)?;
    if let Some(ref route) = self.matched_route {
      write!(f, " route={route}")?;
    }
    write!(f, " status={} latency_ms={:.3}", self.status, self.latency_ms())?;
    if let Some(ref req_id) = self.request_id {
      write!(f, " request_id={req_id}")?;
    }
    Ok(())
  }
}
#[cfg(not(target_arch = "wasm32"))]
mod native {
  use super::{TraceLevel, TraceRecord, TracingConfig};
  use crate::{Request, Res, ResponseInfo, Server, ServerError, ServerHookHandle};
  use cordis_core::{Context, FastBuildHasher};
  use std::collections::HashSet;
  use std::io::Write;
  use std::sync::Arc;

  pub fn register(ctx: &Context, cfg: TracingConfig) -> Res<Arc<ServerHookHandle>> {
    register_with_sink(ctx, cfg, |record, _, _| {
      let mut stderr = std::io::stderr().lock();
      let _ = writeln!(stderr, "{record}");
    })
  }
  pub fn register_with_sink<F>(ctx: &Context, cfg: TracingConfig, sink: F) -> Res<Arc<ServerHookHandle>>
  where
    F: Fn(TraceRecord, &Request, &ResponseInfo) + Send + Sync + 'static,
  {
    let srv = ctx.get_named::<Server>("std:server").ok_or_else(|| ServerError::internal("std:server not registered"))?;
    bail_if!(!cfg.enabled, Ok(srv.noop_hook_handle()));
    let skip_paths: HashSet<Box<str>, FastBuildHasher> = cfg.skip_paths.into_iter().map(String::into_boxed_str).collect();
    let has_skips = !skip_paths.is_empty();
    let min_level = cfg.min_level;
    let sink = Arc::new(sink);
    srv.on_response(ctx, move |req, info| {
      let level = TraceLevel::from_status(info.status());
      if level >= min_level && !(has_skips && skip_paths.contains(req.path())) {
        let record = TraceRecord {
          level,
          method: req.method().to_owned(),
          path: req.path().to_owned(),
          matched_route: info.matched_route().map(str::to_owned),
          status: info.status(),
          latency: info.latency(),
          request_id: info.request_id().map(str::to_owned),
        };
        sink(record, &req, &info);
      }
      std::future::ready(())
    })
  }
}
#[cfg(not(target_arch = "wasm32"))]
pub use native::{register, register_with_sink};
