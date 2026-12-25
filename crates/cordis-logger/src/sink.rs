use std::collections::HashMap;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use cordis_core::lock::lock;

use crate::format::{EncodeScratch, FormatOptions, OutputFormat, encode_record_into};
#[cfg(not(target_arch = "wasm32"))]
use crate::format::{encode_record_append, with_encoded_record};
use crate::level::{LogLevelFilter, LoggerLevel, lookup_prefix_with_default};
use crate::message::Message;

pub const DEFAULT_QUEUE_CAPACITY: usize = 4_096;
pub const DEFAULT_QUEUE_MAX_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum BackpressureMode {
  #[default]
  Lossy,
  Block,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExporterConfig {
  pub levels: Option<HashMap<String, u8>>,
  pub format: OutputFormat,
  pub timestamps: bool,
  pub ansi: bool,
  pub queue_capacity: usize,
  pub queue_max_bytes: usize,
  pub backpressure: BackpressureMode,
}
impl Default for ExporterConfig {
  fn default() -> Self {
    Self {
      levels: None,
      format: OutputFormat::default(),
      timestamps: true,
      ansi: false,
      queue_capacity: DEFAULT_QUEUE_CAPACITY,
      queue_max_bytes: DEFAULT_QUEUE_MAX_BYTES,
      backpressure: BackpressureMode::Lossy,
    }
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
  pub fn with_queue_capacity(mut self, capacity: usize) -> Self {
    self.queue_capacity = capacity;
    self
  }
  pub fn with_queue_max_bytes(mut self, max_bytes: usize) -> Self {
    self.queue_max_bytes = max_bytes;
    self
  }
  pub fn with_backpressure(mut self, mode: BackpressureMode) -> Self {
    self.backpressure = mode;
    self
  }
  #[inline]
  pub fn effective_level(&self, name: &str, fallback: Option<u8>) -> u8 {
    let lvl = self.levels.as_ref().filter(|m| !m.is_empty()).and_then(|m| {
      if m.len() == 1
        && let Some(&d) = m.get("default")
      {
        return Some(d);
      }
      lookup_prefix_with_default(m, name)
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
  fn dropped_count(&self) -> u64 {
    0
  }
}

#[derive(Default)]
pub(crate) struct ErrorSlot {
  // Even = no error active; Odd = error active.
  epoch: AtomicU32,
  err: Mutex<Option<String>>,
}
impl ErrorSlot {
  pub(crate) fn get(&self) -> Option<String> {
    ((self.epoch.load(Ordering::Acquire) & 1) != 0).then(|| lock(&self.err).clone()).flatten()
  }
  #[inline]
  #[cfg(not(target_arch = "wasm32"))]
  fn epoch_relaxed(&self) -> u32 {
    self.epoch.load(Ordering::Relaxed)
  }
  #[cold]
  fn set_err(&self, err: String) {
    let mut g = lock(&self.err);
    *g = Some(err);
    let cur = self.epoch.load(Ordering::Relaxed);
    let next = if (cur & 1) == 0 { cur.wrapping_add(1) } else { cur.wrapping_add(2) };
    self.epoch.store(next, Ordering::Release);
  }
  #[inline]
  #[cfg(not(target_arch = "wasm32"))]
  fn clear_if_epoch(&self, expected_epoch: u32) {
    if (self.epoch.load(Ordering::Relaxed) & 1) == 0 {
      return;
    }
    self.clear_if_epoch_slow(expected_epoch);
  }
  #[cold]
  #[cfg(not(target_arch = "wasm32"))]
  fn clear_if_epoch_slow(&self, expected_epoch: u32) {
    let mut g = lock(&self.err);
    let cur = self.epoch.load(Ordering::Acquire);
    if (cur & 1) != 0 && cur == expected_epoch {
      *g = None;
      self.epoch.store(cur.wrapping_add(1), Ordering::Release);
    }
  }
  #[cfg(target_arch = "wasm32")]
  fn set(&self, err: Option<String>) {
    match err {
      Some(e) => self.set_err(e),
      None if (self.epoch.load(Ordering::Relaxed) & 1) != 0 => {
        let mut g = lock(&self.err);
        *g = None;
        let cur = self.epoch.load(Ordering::Relaxed);
        if (cur & 1) != 0 {
          self.epoch.store(cur.wrapping_add(1), Ordering::Release);
        }
      }
      None => {}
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
      fn dropped_count(&self) -> u64 {
        Self::dropped_count(self)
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
    pub(super) fn stdio(_queue_capacity: usize, _queue_max_bytes: usize, _backpressure: BackpressureMode) -> Self {
      Self { scratch: Mutex::new(EncodeScratch::new(256)) }
    }
    pub(super) fn write_record(&self, msg: &Arc<Message>, opts: FormatOptions, _mode: BackpressureMode, last_error: &Arc<ErrorSlot>) -> Result<(), String> {
      let res = (|| {
        let mut scratch = lock(&self.scratch);
        encode_record_into(opts, msg, &mut scratch)?;
        let wr = if matches!(msg.kind, LoggerType::Error | LoggerType::Warn) { io::stderr().write_all(&scratch.buf) } else { io::stdout().write_all(&scratch.buf) };
        wr.map_err(|e| e.to_string())
      })();
      last_error.set(res.as_ref().err().cloned());
      res
    }
    pub(super) fn dropped_count(&self) -> u64 {
      0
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
  use std::sync::atomic::{AtomicU64, AtomicUsize};
  use std::sync::{Condvar, OnceLock, mpsc as std_mpsc};
  use std::thread;
  use std::time::{Duration, Instant};

  use super::*;
  use crate::level::LoggerType;

  const WORKER_BUF_INIT_CAP: usize = 512;
  const WORKER_BUF_MAX_RETAIN: usize = 64 * 1024;
  const WORKER_BATCH_FLUSH_BYTES: usize = 32 * 1024;
  const INLINE_ENCODE_THRESHOLD: usize = 4 * 1024;
  const INLINE_ARENA_MAX_CAP: usize = 256 * 1024;
  const WORKER_FLUSH_INTERVAL: Duration = Duration::from_millis(50);

  enum RecordPayload {
    Message { msg: Arc<Message>, opts: FormatOptions },
    Encoded { start: usize, end: usize, ts: u64, is_stderr: bool },
    OwnedEncoded { bytes: Box<[u8]>, ts: u64, is_stderr: bool },
    BatchScratch { ts: u64, is_stderr: bool, err: Option<Box<str>> },
  }
  enum WorkerCmd<P = ()> {
    Write { payload: RecordPayload, err_gen: u32, extra: P },
    Flush(std_mpsc::SyncSender<()>),
    FlushAsync,
  }
  struct QueueState<P> {
    queue: Vec<WorkerCmd<P>>,
    encoded_bytes: Vec<u8>,
    queued_bytes: usize,
    draining_bytes: usize,
    closed: bool,
    worker_waiting: bool,
    waiters_full: usize,
  }
  #[repr(align(128))]
  struct CachePadded<T>(T);

  struct SharedQueue<P> {
    cap: usize,
    max_bytes: usize,
    queued: AtomicUsize,
    in_flight_bytes: AtomicUsize,
    urgent: AtomicBool,
    state: CachePadded<Mutex<QueueState<P>>>,
    not_empty: Condvar,
    not_full: Condvar,
  }
  impl<P> SharedQueue<P> {
    #[inline]
    fn push_locked(&self, g: &mut QueueState<P>, cmd: WorkerCmd<P>, payload_bytes: usize, is_urgent: bool) -> bool {
      g.queue.push(cmd);
      g.queued_bytes = g.queued_bytes.saturating_add(payload_bytes);
      self.queued.store(g.queue.len(), Ordering::Relaxed);
      self.in_flight_bytes.store(g.queued_bytes.saturating_add(g.draining_bytes), Ordering::Relaxed);
      if is_urgent {
        self.urgent.store(true, Ordering::Release);
      }
      if g.worker_waiting {
        g.worker_waiting = false;
        true
      } else {
        false
      }
    }
    #[inline]
    fn bytes_full(&self, g: &QueueState<P>, payload_bytes: usize) -> bool {
      let in_flight = g.queued_bytes.saturating_add(g.draining_bytes);
      if payload_bytes == 0 { in_flight >= self.max_bytes } else { in_flight.saturating_add(payload_bytes) > self.max_bytes }
    }
  }
  trait CoalesceTarget {
    fn same_target(&self, other: &Self) -> bool;
  }
  impl CoalesceTarget for () {
    #[inline]
    fn same_target(&self, _other: &Self) -> bool {
      true
    }
  }
  impl CoalesceTarget for Arc<ErrorSlot> {
    #[inline]
    fn same_target(&self, other: &Self) -> bool {
      Arc::ptr_eq(self, other)
    }
  }
  struct WorkerHandle<P = ()> {
    q: Arc<SharedQueue<P>>,
    join: Mutex<Option<thread::JoinHandle<()>>>,
  }
  impl<P: Send + 'static> WorkerHandle<P> {
    fn spawn_sink<S: Send + 'static>(
      name: &str, cap: usize, max_bytes: usize, coalesce_encoded: bool, mut state: S, mut on_write: impl FnMut(&mut S, RecordPayload, &[u8], u32, P, &mut EncodeScratch) + Send + 'static,
      mut on_flush: impl FnMut(&mut S, bool) + Send + 'static,
    ) -> Result<Self, String>
    where
      P: CoalesceTarget,
    {
      let cap = cap.max(1);
      let max_bytes = max_bytes.max(1);
      let arena_cap = max_bytes.min(INLINE_ARENA_MAX_CAP);
      let q = Arc::new(SharedQueue {
        cap,
        max_bytes,
        queued: AtomicUsize::new(0),
        in_flight_bytes: AtomicUsize::new(0),
        urgent: AtomicBool::new(false),
        state: CachePadded(Mutex::new(QueueState {
          queue: Vec::with_capacity(cap.min(1024)),
          encoded_bytes: Vec::with_capacity(arena_cap),
          queued_bytes: 0,
          draining_bytes: 0,
          closed: false,
          worker_waiting: false,
          waiters_full: 0,
        })),
        not_empty: Condvar::new(),
        not_full: Condvar::new(),
      });
      let worker_q = Arc::clone(&q);
      let handle = thread::Builder::new()
        .name(name.to_owned())
        .spawn(move || {
          let mut scratch = EncodeScratch::new(WORKER_BUF_INIT_CAP);
          let mut local: Vec<WorkerCmd<P>> = Vec::with_capacity(cap.min(1024));
          let mut local_bytes: Vec<u8> = Vec::with_capacity(arena_cap);
          let mut dirty_since: Option<Instant> = None;
          let mut writes_since_check: u32 = 0;
          let mut flush_now = |state: &mut S, dirty: &mut Option<Instant>, count: &mut u32, explicit: bool| {
            on_flush(state, explicit);
            *dirty = None;
            *count = 0;
          };
          'worker: loop {
            let (batch_bytes, wake_full) = {
              let mut g = lock(&worker_q.state.0);
              while g.queue.is_empty() && !g.closed {
                worker_q.queued.store(0, Ordering::Relaxed);
                worker_q.urgent.store(false, Ordering::Relaxed);
                if let Some(since) = dirty_since {
                  let rem = WORKER_FLUSH_INTERVAL.saturating_sub(since.elapsed());
                  if rem.is_zero() {
                    drop(g);
                    flush_now(&mut state, &mut dirty_since, &mut writes_since_check, false);
                    g = lock(&worker_q.state.0);
                    continue;
                  }
                  g.worker_waiting = true;
                  let (next_g, timeout_res) = worker_q.not_empty.wait_timeout(g, rem).unwrap_or_else(|e| e.into_inner());
                  g = next_g;
                  g.worker_waiting = false;
                  if timeout_res.timed_out() && g.queue.is_empty() && !g.closed {
                    drop(g);
                    flush_now(&mut state, &mut dirty_since, &mut writes_since_check, false);
                    g = lock(&worker_q.state.0);
                  }
                } else {
                  g.worker_waiting = true;
                  g = worker_q.not_empty.wait(g).unwrap_or_else(|e| e.into_inner());
                  g.worker_waiting = false;
                }
              }
              if g.queue.is_empty() && g.closed {
                break 'worker;
              }
              std::mem::swap(&mut g.queue, &mut local);
              std::mem::swap(&mut g.encoded_bytes, &mut local_bytes);
              let batch_bytes = g.queued_bytes;
              g.queued_bytes = 0;
              g.draining_bytes = batch_bytes;
              worker_q.queued.store(0, Ordering::Relaxed);
              worker_q.urgent.store(false, Ordering::Relaxed);
              (batch_bytes, g.waiters_full > 0 && batch_bytes < worker_q.max_bytes)
            };
            if wake_full {
              worker_q.not_full.notify_all();
            }
            let mut batch_dirty = false;
            let mut drain = local.drain(..);
            while let Some(cmd) = drain.next() {
              match cmd {
                WorkerCmd::Write { payload, mut err_gen, extra } => {
                  let mut merged = 1u32;
                  let payload = match payload {
                    RecordPayload::Encoded { start, mut end, ts, is_stderr } if coalesce_encoded => {
                      while let Some(WorkerCmd::Write { payload: RecordPayload::Encoded { start: ns, end: ne, is_stderr: nerr, .. }, err_gen: ng, extra: next_extra }) = drain.as_slice().first() {
                        if *ns == end && *nerr == is_stderr && extra.same_target(next_extra) {
                          end = *ne;
                          err_gen = *ng;
                          merged = merged.wrapping_add(1);
                          let _ = drain.next();
                        } else {
                          break;
                        }
                      }
                      RecordPayload::Encoded { start, end, ts, is_stderr }
                    }
                    RecordPayload::Message { msg, opts } if coalesce_encoded => {
                      let is_stderr = matches!(msg.kind, LoggerType::Error | LoggerType::Warn);
                      let ts = msg.ts;
                      scratch.buf.clear();
                      let mut batch_err = None;
                      if let Err(e) = encode_record_append(opts, &msg, &mut scratch) {
                        batch_err = Some(e.into_boxed_str());
                      } else {
                        while scratch.buf.len() < WORKER_BATCH_FLUSH_BYTES {
                          let can_merge = matches!(
                            drain.as_slice().first(),
                            Some(WorkerCmd::Write { payload: RecordPayload::Message { msg: nm, .. }, extra: next_extra, .. })
                              if matches!(nm.kind, LoggerType::Error | LoggerType::Warn) == is_stderr && extra.same_target(next_extra)
                          );
                          if !can_merge {
                            break;
                          }
                          if let Some(WorkerCmd::Write { payload: RecordPayload::Message { msg: nm, opts: nopts }, err_gen: ng, .. }) = drain.next() {
                            match encode_record_append(nopts, &nm, &mut scratch) {
                              Ok(()) => {
                                err_gen = ng;
                                merged = merged.wrapping_add(1);
                              }
                              Err(e) => {
                                batch_err = Some(e.into_boxed_str());
                                break;
                              }
                            }
                          }
                        }
                      }
                      RecordPayload::BatchScratch { ts, is_stderr, err: batch_err }
                    }
                    other => other,
                  };
                  on_write(&mut state, payload, &local_bytes, err_gen, extra, &mut scratch);
                  batch_dirty = true;
                  let prev_bucket = writes_since_check >> 8;
                  writes_since_check = writes_since_check.wrapping_add(merged);
                  if (writes_since_check >> 8) != prev_bucket {
                    let now = Instant::now();
                    match dirty_since {
                      Some(since) if now.saturating_duration_since(since) >= WORKER_FLUSH_INTERVAL => {
                        flush_now(&mut state, &mut dirty_since, &mut writes_since_check, false);
                        batch_dirty = false;
                      }
                      None => dirty_since = Some(now),
                      Some(_) => {}
                    }
                  }
                }
                WorkerCmd::Flush(ack) => {
                  flush_now(&mut state, &mut dirty_since, &mut writes_since_check, true);
                  batch_dirty = false;
                  let _ = ack.send(());
                }
                WorkerCmd::FlushAsync => {
                  flush_now(&mut state, &mut dirty_since, &mut writes_since_check, false);
                  batch_dirty = false;
                }
              }
            }
            drop(drain);
            scratch.maybe_shrink(WORKER_BUF_MAX_RETAIN);
            local_bytes.clear();
            if batch_bytes > 0 {
              let wake_full = {
                let mut g = lock(&worker_q.state.0);
                g.draining_bytes = 0;
                worker_q.in_flight_bytes.store(g.queued_bytes, Ordering::Release);
                g.waiters_full > 0
              };
              if wake_full {
                worker_q.not_full.notify_all();
              }
            }
            if batch_dirty && dirty_since.is_none() {
              dirty_since = Some(Instant::now());
            }
            let target = worker_q.cap.min(64);
            for _ in 0..256 {
              if worker_q.urgent.load(Ordering::Acquire) || worker_q.queued.load(Ordering::Relaxed) >= target {
                break;
              }
              std::hint::spin_loop();
            }
          }
          on_flush(&mut state, true);
          let wake_full = {
            let mut g = lock(&worker_q.state.0);
            g.closed = true;
            g.waiters_full > 0
          };
          if wake_full {
            worker_q.not_full.notify_all();
          }
        })
        .map_err(|e| format!("failed to spawn {name} worker: {e}"))?;
      Ok(Self { q, join: Mutex::new(Some(handle)) })
    }
    #[inline]
    fn send_with(
      &self, payload_bytes: usize, make_cmd: impl FnOnce(&mut Vec<u8>) -> WorkerCmd<P>, mode: BackpressureMode, dropped: &AtomicU64, last_error: &ErrorSlot, label: &str,
    ) -> Result<(), String> {
      let res = {
        let mut g = lock(&self.q.state.0);
        match mode {
          BackpressureMode::Lossy => {
            if g.closed {
              Err("worker disconnected")
            } else if g.queue.len() >= self.q.cap || self.q.bytes_full(&g, payload_bytes) {
              dropped.fetch_add(1, Ordering::Relaxed);
              Err("queue full; record dropped")
            } else {
              let cmd = make_cmd(&mut g.encoded_bytes);
              Ok(self.q.push_locked(&mut g, cmd, payload_bytes, false))
            }
          }
          BackpressureMode::Block => {
            while !g.closed {
              let oversized_empty = payload_bytes > self.q.max_bytes && g.queue.is_empty() && g.draining_bytes == 0;
              if g.queue.len() < self.q.cap && (!self.q.bytes_full(&g, payload_bytes) || oversized_empty) {
                break;
              }
              g.waiters_full += 1;
              g = self.q.not_full.wait(g).unwrap_or_else(|e| e.into_inner());
              g.waiters_full -= 1;
            }
            if g.closed {
              Err("worker disconnected")
            } else {
              let cmd = make_cmd(&mut g.encoded_bytes);
              Ok(self.q.push_locked(&mut g, cmd, payload_bytes, false))
            }
          }
        }
      };
      match res {
        Ok(wake) => {
          if wake {
            self.q.not_empty.notify_one();
          }
          Ok(())
        }
        Err(suffix) => {
          let err = format!("{label} {suffix}");
          last_error.set_err(err.clone());
          Err(err)
        }
      }
    }
    fn flush_blocking(&self) {
      let (ack_tx, ack_rx) = std_mpsc::sync_channel(1);
      let (pushed, wake) = {
        let mut g = lock(&self.q.state.0);
        if g.closed { (false, false) } else { (true, self.q.push_locked(&mut g, WorkerCmd::Flush(ack_tx), 0, true)) }
      };
      if wake {
        self.q.not_empty.notify_one();
      }
      if pushed {
        let _ = ack_rx.recv();
      } else {
        drop(lock(&self.join));
      }
    }
    fn flush_nonblocking(&self) {
      let wake = {
        let mut g = lock(&self.q.state.0);
        if !g.closed && g.queue.len() < self.q.cap { self.q.push_locked(&mut g, WorkerCmd::FlushAsync, 0, true) } else { false }
      };
      if wake {
        self.q.not_empty.notify_one();
      }
    }
    fn shutdown_blocking(&self) {
      let (wake_worker, wake_full) = {
        let mut g = lock(&self.q.state.0);
        if !g.closed {
          g.closed = true;
          self.q.urgent.store(true, Ordering::Release);
          let ww = g.worker_waiting;
          g.worker_waiting = false;
          (ww, g.waiters_full > 0)
        } else {
          (false, false)
        }
      };
      if wake_worker {
        self.q.not_empty.notify_one();
      }
      if wake_full {
        self.q.not_full.notify_all();
      }
      let mut join = lock(&self.join);
      if let Some(handle) = join.take() {
        let _ = handle.join();
      }
    }
  }

  struct SendCtx<'a> {
    mode: BackpressureMode,
    pre_encode: bool,
    dropped: &'a AtomicU64,
    last_error: &'a ErrorSlot,
    label: &'a str,
  }

  #[inline]
  fn send_encoded<P: Send + 'static>(w: &WorkerHandle<P>, bytes: &[u8], ts: u64, is_stderr: bool, extra: P, ctx: &SendCtx<'_>) -> Result<(), String> {
    let err_gen = ctx.last_error.epoch_relaxed();
    let len = bytes.len();
    if len > INLINE_ENCODE_THRESHOLD {
      let staged = (ctx.mode == BackpressureMode::Block || len <= w.q.max_bytes).then(|| Box::<[u8]>::from(bytes));
      return w.send_with(
        len,
        |_| WorkerCmd::Write { payload: RecordPayload::OwnedEncoded { bytes: staged.unwrap_or_else(|| Box::from(bytes)), ts, is_stderr }, err_gen, extra },
        ctx.mode,
        ctx.dropped,
        ctx.last_error,
        ctx.label,
      );
    }
    w.send_with(
      len,
      |buf| {
        if len <= buf.capacity().saturating_sub(buf.len()) {
          let start = buf.len();
          buf.extend_from_slice(bytes);
          WorkerCmd::Write { payload: RecordPayload::Encoded { start, end: buf.len(), ts, is_stderr }, err_gen, extra }
        } else {
          WorkerCmd::Write { payload: RecordPayload::OwnedEncoded { bytes: Box::from(bytes), ts, is_stderr }, err_gen, extra }
        }
      },
      ctx.mode,
      ctx.dropped,
      ctx.last_error,
      ctx.label,
    )
  }

  fn enqueue_record<'a, P: Send + 'static>(init: impl FnOnce() -> &'a Result<WorkerHandle<P>, String>, msg: &Arc<Message>, opts: FormatOptions, extra: P, ctx: SendCtx<'_>) -> Result<(), String> {
    let ts = msg.ts;
    let is_stderr = matches!(msg.kind, LoggerType::Error | LoggerType::Warn);
    match init() {
      Ok(w) => {
        let q = w.q.queued.load(Ordering::Relaxed);
        let in_flight = w.q.in_flight_bytes.load(Ordering::Relaxed);
        let has_room = ctx.mode == BackpressureMode::Block || (q < w.q.cap && in_flight < w.q.max_bytes);
        let should_pre_encode = has_room && (ctx.pre_encode || opts.format == OutputFormat::Json || (w.q.cap >= 64 && q >= w.q.cap / 2));
        if should_pre_encode {
          with_encoded_record(opts, msg, |bytes| send_encoded(w, bytes, ts, is_stderr, extra, &ctx)).inspect_err(|err| ctx.last_error.set_err(err.clone()))
        } else {
          let err_gen = ctx.last_error.epoch_relaxed();
          w.send_with(0, |_| WorkerCmd::Write { payload: RecordPayload::Message { msg: Arc::clone(msg), opts }, err_gen, extra }, ctx.mode, ctx.dropped, ctx.last_error, ctx.label)
        }
      }
      Err(err) => {
        ctx.last_error.set_err(err.clone());
        Err(err.clone())
      }
    }
  }

  #[inline]
  fn dispatch_payload(payload: RecordPayload, encoded_bytes: &[u8], scratch: &mut EncodeScratch, mut write: impl FnMut(u64, bool, &[u8]) -> Result<(), String>) -> Result<(), String> {
    match payload {
      RecordPayload::Encoded { start, end, ts, is_stderr } => write(ts, is_stderr, &encoded_bytes[start..end]),
      RecordPayload::OwnedEncoded { bytes, ts, is_stderr } => write(ts, is_stderr, &bytes),
      RecordPayload::BatchScratch { ts, is_stderr, err } => {
        if !scratch.buf.is_empty() {
          write(ts, is_stderr, &scratch.buf)?;
        }
        err.map_or(Ok(()), |e| Err(e.into_string()))
      }
      RecordPayload::Message { msg, opts } => {
        encode_record_into(opts, &msg, scratch)?;
        write(msg.ts, matches!(msg.kind, LoggerType::Error | LoggerType::Warn), &scratch.buf)
      }
    }
  }

  struct ConsoleSink {
    out: BufWriter<io::Stdout>,
    err: BufWriter<io::Stderr>,
    out_slots: Vec<Arc<ErrorSlot>>,
    err_slots: Vec<Arc<ErrorSlot>>,
  }
  impl ConsoleSink {
    fn stdio() -> Self {
      Self { out: BufWriter::with_capacity(64 * 1024, io::stdout()), err: BufWriter::with_capacity(64 * 1024, io::stderr()), out_slots: Vec::new(), err_slots: Vec::new() }
    }
    fn write_raw(&mut self, buf: &[u8], stderr: bool, slot: &Arc<ErrorSlot>) -> Result<(), String> {
      let (res, pending) = if stderr { (self.err.write_all(buf), &mut self.err_slots) } else { (self.out.write_all(buf), &mut self.out_slots) };
      res.map_err(|e| e.to_string())?;
      if !pending.iter().any(|s| Arc::ptr_eq(s, slot)) {
        pending.push(Arc::clone(slot));
      }
      Ok(())
    }
    fn flush_stream<W: Write>(writer: &mut BufWriter<W>, slots: &mut Vec<Arc<ErrorSlot>>) {
      if !slots.is_empty() {
        let err = writer.flush().err().map(|e| e.to_string());
        for slot in slots.drain(..) {
          if let Some(ref msg) = err {
            slot.set_err(msg.clone());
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
        DEFAULT_QUEUE_MAX_BYTES,
        true,
        ConsoleSink::stdio(),
        |sink, payload, encoded_bytes, err_gen, slot, scratch| match dispatch_payload(payload, encoded_bytes, scratch, |_ts, is_stderr, buf| sink.write_raw(buf, is_stderr, &slot)) {
          Ok(()) => slot.clear_if_epoch(err_gen),
          Err(e) => slot.set_err(e),
        },
        |sink, _| sink.flush_dirty(),
      )
    })
  }

  pub(crate) struct LazyWorker<S> {
    thread_name: &'static str,
    label: &'static str,
    queue_capacity: usize,
    queue_max_bytes: usize,
    backpressure: BackpressureMode,
    coalesce_encoded: bool,
    dropped: AtomicU64,
    closed: AtomicBool,
    init: Mutex<Option<S>>,
    worker: OnceLock<Result<WorkerHandle<()>, String>>,
  }
  impl<S: Send + 'static> LazyWorker<S> {
    pub(crate) fn new(thread_name: &'static str, label: &'static str, queue_capacity: usize, queue_max_bytes: usize, backpressure: BackpressureMode, coalesce_encoded: bool, state: S) -> Self {
      Self {
        thread_name,
        label,
        queue_capacity,
        queue_max_bytes,
        backpressure,
        coalesce_encoded,
        dropped: AtomicU64::new(0),
        closed: AtomicBool::new(false),
        init: Mutex::new(Some(state)),
        worker: OnceLock::new(),
      }
    }
    pub(crate) fn write_record<W, F>(&self, msg: &Arc<Message>, opts: FormatOptions, last_error: &Arc<ErrorSlot>, mut on_write: W, mut on_flush: F) -> Result<(), String>
    where
      W: FnMut(&mut S, &mut bool, u64, bool, &[u8]) -> Result<(), String> + Send + 'static,
      F: FnMut(&mut S) -> io::Result<()> + Send + 'static,
    {
      if self.closed.load(Ordering::Acquire) {
        let err = format!("{} worker disconnected", self.label);
        last_error.set_err(err.clone());
        return Err(err);
      }
      enqueue_record(
        || {
          self.worker.get_or_init(|| {
            let state = {
              let mut init = lock(&self.init);
              if self.closed.load(Ordering::Acquire) {
                let _ = init.take();
                return Err(format!("{} worker disconnected", self.label));
              }
              init.take().ok_or_else(|| format!("{} worker disconnected", self.label))?
            };
            let (w_slot, f_slot) = (Arc::clone(last_error), Arc::clone(last_error));
            WorkerHandle::spawn_sink(
              self.thread_name,
              self.queue_capacity,
              self.queue_max_bytes,
              self.coalesce_encoded,
              (state, false),
              move |(state, dirty), payload, encoded_bytes, err_gen, (), scratch| match dispatch_payload(payload, encoded_bytes, scratch, |ts, is_stderr, buf| {
                on_write(state, dirty, ts, is_stderr, buf)
              }) {
                Ok(()) => w_slot.clear_if_epoch(err_gen),
                Err(e) => w_slot.set_err(e),
              },
              move |(state, dirty), explicit| {
                if explicit || *dirty {
                  *dirty = false;
                  if let Err(e) = on_flush(state) {
                    f_slot.set_err(e.to_string());
                  }
                }
              },
            )
          })
        },
        msg,
        opts,
        (),
        SendCtx { mode: self.backpressure, pre_encode: true, dropped: &self.dropped, last_error, label: self.label },
      )
    }
    pub(crate) fn dropped_count(&self) -> u64 {
      self.dropped.load(Ordering::Relaxed)
    }
    fn with_worker(&self, f: impl FnOnce(&WorkerHandle<()>)) {
      if let Some(Ok(w)) = self.worker.get() {
        f(w);
      }
    }
    pub(crate) fn flush(&self) {
      self.with_worker(WorkerHandle::flush_blocking);
    }
    pub(crate) fn shutdown(&self) {
      self.closed.store(true, Ordering::Release);
      let _ = lock(&self.init).take();
      if let Ok(w) = self.worker.get_or_init(|| Err(format!("{} worker disconnected", self.label))) {
        w.shutdown_blocking();
      }
    }
  }

  enum ConsoleWorker {
    Shared { wrote: AtomicBool, dropped: AtomicU64 },
    Dedicated(Box<LazyWorker<ConsoleSink>>),
  }
  pub(super) struct ConsoleBackend(ConsoleWorker);
  impl ConsoleBackend {
    pub(super) fn stdio(queue_capacity: usize, queue_max_bytes: usize, backpressure: BackpressureMode) -> Self {
      Self(if queue_capacity == DEFAULT_QUEUE_CAPACITY && queue_max_bytes == DEFAULT_QUEUE_MAX_BYTES {
        ConsoleWorker::Shared { wrote: AtomicBool::new(false), dropped: AtomicU64::new(0) }
      } else {
        ConsoleWorker::Dedicated(Box::new(LazyWorker::new("cordis-console", "console exporter", queue_capacity, queue_max_bytes, backpressure, true, ConsoleSink::stdio())))
      })
    }
    pub(super) fn write_record(&self, msg: &Arc<Message>, opts: FormatOptions, mode: BackpressureMode, last_error: &Arc<ErrorSlot>) -> Result<(), String> {
      match &self.0 {
        ConsoleWorker::Shared { wrote, dropped } => enqueue_record(
          || {
            wrote.store(true, Ordering::Release);
            stdio_worker()
          },
          msg,
          opts,
          Arc::clone(last_error),
          SendCtx { mode, pre_encode: true, dropped, last_error, label: "console exporter" },
        ),
        ConsoleWorker::Dedicated(worker) => worker.write_record(
          msg,
          opts,
          last_error,
          |sink, dirty, _ts, is_stderr, bytes| {
            let res = if is_stderr { sink.err.write_all(bytes) } else { sink.out.write_all(bytes) };
            res.map(|()| *dirty = true).map_err(|e| e.to_string())
          },
          |sink| {
            let r1 = sink.out.flush();
            let r2 = sink.err.flush();
            r1.and(r2)
          },
        ),
      }
    }
    pub(super) fn dropped_count(&self) -> u64 {
      match &self.0 {
        ConsoleWorker::Shared { dropped, .. } => dropped.load(Ordering::Relaxed),
        ConsoleWorker::Dedicated(worker) => worker.dropped_count(),
      }
    }
    fn with_stdio_worker(wrote: &AtomicBool, f: impl FnOnce(&WorkerHandle<Arc<ErrorSlot>>)) {
      if wrote.load(Ordering::Acquire)
        && let Some(Ok(w)) = STDIO_WORKER.get()
      {
        f(w);
      }
    }
    pub(super) fn flush(&self) {
      match &self.0 {
        ConsoleWorker::Shared { wrote, .. } => Self::with_stdio_worker(wrote, WorkerHandle::flush_blocking),
        ConsoleWorker::Dedicated(worker) => worker.flush(),
      }
    }
    pub(super) fn shutdown(&self) {
      match &self.0 {
        ConsoleWorker::Shared { wrote, .. } => Self::with_stdio_worker(wrote, WorkerHandle::flush_nonblocking),
        ConsoleWorker::Dedicated(worker) => worker.shutdown(),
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
  pub fn with_config(mut config: ExporterConfig) -> Self {
    if config.queue_capacity == 0 {
      config.queue_capacity = DEFAULT_QUEUE_CAPACITY;
    }
    if config.queue_max_bytes == 0 {
      config.queue_max_bytes = DEFAULT_QUEUE_MAX_BYTES;
    }
    let backend = backend::ConsoleBackend::stdio(config.queue_capacity, config.queue_max_bytes, config.backpressure);
    Self { config, backend, last_error: Arc::default() }
  }
  pub fn last_error(&self) -> Option<String> {
    self.last_error.get()
  }
  pub fn dropped_count(&self) -> u64 {
    self.backend.dropped_count()
  }
  fn write_record(&self, msg: &Arc<Message>, opts: FormatOptions) -> Result<(), String> {
    self.backend.write_record(msg, opts, self.config.backpressure, &self.last_error)
  }
  fn flush_sink(&self) {
    self.backend.flush();
  }
  fn shutdown_sink(&self) {
    self.backend.shutdown();
  }
}
impl_sink_exporter!(ConsoleExporter);
