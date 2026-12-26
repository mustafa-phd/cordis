use std::collections::HashMap;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::atomic::{AtomicBool, AtomicU8};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use cordis_core::lock::lock;

#[cfg(not(target_arch = "wasm32"))]
use crate::format::with_encoded_record;
#[cfg(target_arch = "wasm32")]
use crate::format::{EncodeScratch, encode_record_into};
use crate::format::{FormatOptions, OutputFormat, TimestampFormat};
use crate::level::{LogLevelFilter, LoggerLevel, LoggerType, lookup_prefix_with_default};
use crate::message::Message;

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

#[inline]
const fn route_to_stderr(kind: LoggerType, stream: ConsoleStream) -> bool {
  matches!(stream, ConsoleStream::Stderr) || matches!(kind, LoggerType::Error | LoggerType::Warn)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExporterConfig {
  pub levels: Option<HashMap<String, u8>>,
  pub format: OutputFormat,
  pub timestamps: bool,
  pub timestamp_format: TimestampFormat,
  pub ansi: bool,
  pub stream: ConsoleStream,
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
      timestamp_format: TimestampFormat::default(),
      ansi: false,
      stream: ConsoleStream::default(),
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
  pub fn with_timestamp_format(mut self, timestamp_format: TimestampFormat) -> Self {
    self.timestamp_format = timestamp_format;
    self
  }
  pub fn with_ansi(mut self, enabled: bool) -> Self {
    self.ansi = enabled;
    self
  }
  pub fn with_stream(mut self, stream: ConsoleStream) -> Self {
    self.stream = stream;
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

#[cfg(not(target_arch = "wasm32"))]
const STATIC_ERRS: [&str; 4] = ["console exporter queue full; record dropped", "console exporter worker disconnected", "file exporter queue full; record dropped", "file exporter worker disconnected"];

#[derive(Default)]
pub(crate) struct ErrorSlot {
  // Even = no error active; Odd = error active.
  epoch: AtomicU32,
  // 0 = dynamic error in `err`; 1..=4 = STATIC_ERRS[kind - 1].
  #[cfg(not(target_arch = "wasm32"))]
  static_kind: AtomicU8,
  err: Mutex<Option<String>>,
}
impl ErrorSlot {
  pub(crate) fn get(&self) -> Option<String> {
    if (self.epoch.load(Ordering::Acquire) & 1) == 0 {
      return None;
    }
    let g = lock(&self.err);
    if (self.epoch.load(Ordering::Acquire) & 1) == 0 {
      return None;
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
      let kind = self.static_kind.load(Ordering::Relaxed) as usize;
      if let Some(msg) = kind.checked_sub(1).and_then(|i| STATIC_ERRS.get(i)) {
        return Some((*msg).to_owned());
      }
    }
    g.clone()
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
    #[cfg(not(target_arch = "wasm32"))]
    self.static_kind.store(0, Ordering::Release);
    let cur = self.epoch.load(Ordering::Relaxed);
    let next = if (cur & 1) == 0 { cur.wrapping_add(1) } else { cur.wrapping_add(2) };
    self.epoch.store(next, Ordering::Release);
  }
  #[inline]
  #[cfg(not(target_arch = "wasm32"))]
  fn set_static_err(&self, kind: u8) {
    let cur = self.epoch.load(Ordering::Relaxed);
    if (cur & 1) != 0 && self.static_kind.load(Ordering::Relaxed) == kind {
      return;
    }
    self.set_static_err_slow(kind);
  }
  #[cold]
  #[cfg(not(target_arch = "wasm32"))]
  fn set_static_err_slow(&self, kind: u8) {
    let mut g = lock(&self.err);
    *g = None;
    self.static_kind.store(kind, Ordering::Release);
    let cur = self.epoch.load(Ordering::Relaxed);
    let next = if (cur & 1) == 0 { cur.wrapping_add(1) } else { cur.wrapping_add(2) };
    self.epoch.store(next, Ordering::Release);
  }
  #[inline]
  #[cfg(not(target_arch = "wasm32"))]
  fn clear_if_epoch(&self, expected_epoch: u32) {
    let cur = self.epoch.load(Ordering::Relaxed);
    if (cur & 1) == 0 || cur != expected_epoch {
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
      self.static_kind.store(0, Ordering::Release);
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

  pub(super) struct ConsoleBackend {
    scratch: Mutex<EncodeScratch>,
  }
  impl ConsoleBackend {
    pub(super) fn stdio(_queue_capacity: usize, _queue_max_bytes: usize, _backpressure: BackpressureMode) -> Self {
      Self { scratch: Mutex::new(EncodeScratch::new(256)) }
    }
    pub(super) fn write_record(&self, msg: &Arc<Message>, opts: FormatOptions, _mode: BackpressureMode, stream: ConsoleStream, last_error: &Arc<ErrorSlot>) -> Result<(), String> {
      let res = (|| {
        let mut scratch = lock(&self.scratch);
        encode_record_into(opts, msg, &mut scratch)?;
        let wr = if route_to_stderr(msg.kind, stream) { io::stderr().write_all(scratch.as_bytes()) } else { io::stdout().write_all(scratch.as_bytes()) };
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
  use std::cell::Cell;
  use std::io::{self, BufWriter, Write};
  use std::sync::atomic::{AtomicU64, AtomicUsize};
  use std::sync::{Condvar, OnceLock, mpsc as std_mpsc};
  use std::thread;
  use std::time::{Duration, Instant};

  use super::*;

  const INLINE_ENCODE_THRESHOLD: usize = 4 * 1024;
  const INLINE_ARENA_MAX_CAP: usize = 256 * 1024;
  const WORKER_FLUSH_INTERVAL: Duration = Duration::from_millis(50);
  const QUEUE_SHARDS: usize = 16;
  const ALL_SHARDS_MASK: u64 = (1u64 << QUEUE_SHARDS) - 1;
  const STATE_WROTE: u8 = 1;
  const STATE_CLOSED: u8 = 2;
  const SLOT_OUT_PENDING: u8 = 1;
  const SLOT_ERR_PENDING: u8 = 2;

  thread_local! {
    static PRODUCER_SHARD: Cell<usize> = const { Cell::new(usize::MAX) };
  }

  #[cold]
  fn init_producer_shard(cell: &Cell<usize>) -> usize {
    static NEXT_SHARD: AtomicUsize = AtomicUsize::new(0);
    let idx = NEXT_SHARD.fetch_add(1, Ordering::Relaxed) & (QUEUE_SHARDS - 1);
    cell.set(idx);
    idx
  }

  #[inline]
  fn producer_shard_idx() -> usize {
    PRODUCER_SHARD
      .try_with(|c| {
        let idx = c.get();
        if idx != usize::MAX { idx } else { init_producer_shard(c) }
      })
      .unwrap_or(0)
  }

  enum RecordPayload {
    Encoded { start: usize, end: usize, ts: u64, is_stderr: bool },
    OwnedEncoded { bytes: Box<[u8]>, ts: u64, is_stderr: bool },
  }
  impl RecordPayload {
    #[inline]
    fn parts<'a>(&'a self, encoded: &'a [u8]) -> (u64, bool, &'a [u8]) {
      match self {
        Self::Encoded { start, end, ts, is_stderr } => (*ts, *is_stderr, &encoded[*start..*end]),
        Self::OwnedEncoded { bytes, ts, is_stderr } => (*ts, *is_stderr, bytes),
      }
    }
  }
  struct QueuedRecord<P = ()> {
    payload: RecordPayload,
    err_gen: u32,
    extra: P,
  }
  struct ShardState<P> {
    queue: Vec<QueuedRecord<P>>,
    encoded_bytes: Vec<u8>,
    queued_bytes: usize,
    avail_items: usize,
    avail_bytes: usize,
  }
  impl<P> ShardState<P> {
    fn new() -> Self {
      Self { queue: Vec::new(), encoded_bytes: Vec::new(), queued_bytes: 0, avail_items: 0, avail_bytes: 0 }
    }
  }
  struct ParkState {
    closed: bool,
    flushes: Vec<std_mpsc::SyncSender<()>>,
  }
  #[repr(align(128))]
  struct CachePadded<T>(T);

  struct SharedQueue<P> {
    cap: usize,
    max_bytes: usize,
    shard_arena_cap: usize,
    batch_items: usize,
    batch_bytes: usize,
    used_items: CachePadded<AtomicUsize>,
    used_bytes: CachePadded<AtomicUsize>,
    non_empty_mask: CachePadded<AtomicU64>,
    worker_sleeping: CachePadded<AtomicBool>,
    waiters_full: CachePadded<AtomicUsize>,
    closed: AtomicBool,
    urgent: AtomicBool,
    shards: [CachePadded<Mutex<ShardState<P>>>; QUEUE_SHARDS],
    park: Mutex<ParkState>,
    not_empty: Condvar,
    not_full: Condvar,
  }
  impl<P> SharedQueue<P> {
    #[inline]
    fn bytes_full(&self, in_flight_bytes: usize, payload_bytes: usize) -> bool {
      in_flight_bytes.saturating_add(payload_bytes) > self.max_bytes
    }
    #[inline]
    fn try_reserve_items(&self, want: usize) -> usize {
      let mut granted = 0usize;
      if self
        .used_items
        .0
        .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
          let avail = self.cap.saturating_sub(cur);
          if avail == 0 {
            return None;
          }
          let take = avail.min(want);
          granted = take;
          Some(cur + take)
        })
        .is_ok()
      {
        granted
      } else {
        0
      }
    }
    #[inline]
    fn try_reserve_bytes(&self, need: usize, want: usize) -> usize {
      let mut granted = 0usize;
      if self
        .used_bytes
        .0
        .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
          if self.bytes_full(cur, need) {
            return None;
          }
          let avail = self.max_bytes.saturating_sub(cur);
          let take = avail.min(want.max(need));
          granted = take;
          Some(cur + take)
        })
        .is_ok()
      {
        granted
      } else {
        0
      }
    }
    #[cold]
    fn try_reserve_oversized_empty(&self, payload_bytes: usize) -> bool {
      if self.used_items.0.load(Ordering::Acquire) != 0 {
        return false;
      }
      if self.used_bytes.0.compare_exchange(0, payload_bytes, Ordering::AcqRel, Ordering::Relaxed).is_err() {
        return false;
      }
      if self.used_items.0.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Relaxed).is_err() {
        self.used_bytes.0.fetch_sub(payload_bytes, Ordering::Release);
        return false;
      }
      true
    }
    #[inline]
    fn release_budget(&self, items: usize, bytes: usize) {
      if items > 0 {
        self.used_items.0.fetch_sub(items, Ordering::SeqCst);
      }
      if bytes > 0 {
        self.used_bytes.0.fetch_sub(bytes, Ordering::SeqCst);
      }
      if self.waiters_full.0.load(Ordering::SeqCst) > 0 {
        let _g = lock(&self.park);
        self.not_full.notify_all();
      }
    }
    #[inline]
    fn release_unused_if_empty(&self, s: &mut ShardState<P>) {
      if s.queue.is_empty() && (s.avail_items > 0 || s.avail_bytes > 0) {
        let ri = std::mem::take(&mut s.avail_items);
        let rb = std::mem::take(&mut s.avail_bytes);
        self.release_budget(ri, rb);
      }
    }
    #[inline]
    fn ensure_budget_locked(&self, s: &mut ShardState<P>, payload_bytes: usize) -> bool {
      if s.avail_items > 0 && s.avail_bytes >= payload_bytes {
        return true;
      }
      self.ensure_budget_slow(s, payload_bytes)
    }
    #[cold]
    fn ensure_budget_slow(&self, s: &mut ShardState<P>, payload_bytes: usize) -> bool {
      let mut granted_items = 0usize;
      if s.avail_items == 0 {
        granted_items = self.try_reserve_items(self.batch_items);
        if granted_items == 0 {
          return false;
        }
        s.avail_items += granted_items;
      }
      let bytes_ok = if payload_bytes == 0 {
        !self.bytes_full(self.used_bytes.0.load(Ordering::Acquire), 0)
      } else if s.avail_bytes < payload_bytes {
        let deficit = payload_bytes - s.avail_bytes;
        let granted = self.try_reserve_bytes(deficit, self.batch_bytes.max(deficit));
        if granted > 0 {
          s.avail_bytes += granted;
          true
        } else {
          false
        }
      } else {
        true
      };
      if !bytes_ok && granted_items > 0 {
        s.avail_items -= granted_items;
        self.release_budget(granted_items, 0);
      }
      bytes_ok
    }
    #[inline]
    fn wake_worker(&self) {
      let _g = lock(&self.park);
      self.not_empty.notify_one();
    }
    fn wake_full_waiters(&self) {
      let _g = lock(&self.park);
      self.not_full.notify_all();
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
  impl CoalesceTarget for u64 {
    #[inline]
    fn same_target(&self, other: &Self) -> bool {
      *self == *other
    }
  }
  struct WorkerHandle<P = ()> {
    q: Arc<SharedQueue<P>>,
    join: Mutex<Option<thread::JoinHandle<()>>>,
  }
  impl<P: Send + 'static> WorkerHandle<P> {
    fn spawn_sink<S: Send + 'static>(
      name: &str, cap: usize, max_bytes: usize, mut coalesce_budget: impl FnMut(&S, u64, usize) -> (u64, u64) + Send + 'static, mut state: S,
      mut on_write: impl FnMut(&mut S, RecordPayload, &[u8], u32, P) + Send + 'static, mut on_flush: impl FnMut(&mut S, bool) + Send + 'static,
    ) -> Result<Self, String>
    where
      P: CoalesceTarget,
    {
      let cap = cap.max(1);
      let max_bytes = max_bytes.max(1);
      let shard_arena_cap = max_bytes.min(INLINE_ARENA_MAX_CAP);
      let batch_items = (cap / (QUEUE_SHARDS * 2)).clamp(1, 64);
      let batch_bytes = (max_bytes / (QUEUE_SHARDS * 2)).clamp(1, 128 * 1024);
      let q = Arc::new(SharedQueue {
        cap,
        max_bytes,
        shard_arena_cap,
        batch_items,
        batch_bytes,
        used_items: CachePadded(AtomicUsize::new(0)),
        used_bytes: CachePadded(AtomicUsize::new(0)),
        non_empty_mask: CachePadded(AtomicU64::new(0)),
        worker_sleeping: CachePadded(AtomicBool::new(false)),
        waiters_full: CachePadded(AtomicUsize::new(0)),
        closed: AtomicBool::new(false),
        urgent: AtomicBool::new(false),
        shards: std::array::from_fn(|_| CachePadded(Mutex::new(ShardState::new()))),
        park: Mutex::new(ParkState { closed: false, flushes: Vec::new() }),
        not_empty: Condvar::new(),
        not_full: Condvar::new(),
      });
      let worker_q = Arc::clone(&q);
      let handle = thread::Builder::new()
        .name(name.to_owned())
        .spawn(move || {
          let mut local: Vec<QueuedRecord<P>> = Vec::with_capacity(cap.min(1024));
          let mut local_bytes: Vec<u8> = Vec::with_capacity(shard_arena_cap);
          let mut pending_flushes: Vec<std_mpsc::SyncSender<()>> = Vec::new();
          let mut dirty_since: Option<Instant> = None;
          let mut writes_since_check: u32 = 0;
          let mut flush_now = |state: &mut S, dirty: &mut Option<Instant>, count: &mut u32, explicit: bool| {
            on_flush(state, explicit);
            *dirty = None;
            *count = 0;
          };
          'worker: loop {
            let mut is_closed = false;
            let mut has_waiters = false;
            let mut mask = if worker_q.urgent.load(Ordering::Acquire) {
              {
                let mut p = lock(&worker_q.park);
                is_closed = p.closed;
                if !p.flushes.is_empty() {
                  pending_flushes.append(&mut p.flushes);
                }
                if !is_closed {
                  worker_q.urgent.store(false, Ordering::Relaxed);
                }
              }
              has_waiters = worker_q.waiters_full.0.load(Ordering::Acquire) > 0;
              let m = worker_q.non_empty_mask.0.swap(0, Ordering::SeqCst);
              if is_closed || !pending_flushes.is_empty() || has_waiters { ALL_SHARDS_MASK } else { m }
            } else {
              worker_q.non_empty_mask.0.swap(0, Ordering::AcqRel)
            };

            if mask == 0 && !is_closed && pending_flushes.is_empty() {
              let mut p = lock(&worker_q.park);
              loop {
                is_closed = p.closed;
                if !p.flushes.is_empty() {
                  pending_flushes.append(&mut p.flushes);
                }
                if is_closed || !pending_flushes.is_empty() || worker_q.urgent.load(Ordering::Acquire) {
                  if !is_closed {
                    worker_q.urgent.store(false, Ordering::Relaxed);
                  }
                  has_waiters = worker_q.waiters_full.0.load(Ordering::Acquire) > 0;
                  let m = worker_q.non_empty_mask.0.swap(0, Ordering::SeqCst);
                  mask = if is_closed || !pending_flushes.is_empty() || has_waiters { ALL_SHARDS_MASK } else { m };
                  if mask != 0 || is_closed || !pending_flushes.is_empty() {
                    break;
                  }
                }
                worker_q.worker_sleeping.0.store(true, Ordering::SeqCst);
                let cur_mask = worker_q.non_empty_mask.0.swap(0, Ordering::SeqCst);
                if cur_mask != 0 {
                  worker_q.worker_sleeping.0.store(false, Ordering::Relaxed);
                  mask = cur_mask;
                  break;
                }
                let timed_out = if let Some(since) = dirty_since {
                  let rem = WORKER_FLUSH_INTERVAL.saturating_sub(since.elapsed());
                  if rem.is_zero() {
                    true
                  } else {
                    let (next_p, timeout_res) = worker_q.not_empty.wait_timeout(p, rem).unwrap_or_else(|e| e.into_inner());
                    p = next_p;
                    timeout_res.timed_out() && !p.closed && p.flushes.is_empty() && worker_q.non_empty_mask.0.load(Ordering::SeqCst) == 0
                  }
                } else {
                  p = worker_q.not_empty.wait(p).unwrap_or_else(|e| e.into_inner());
                  false
                };
                worker_q.worker_sleeping.0.store(false, Ordering::Relaxed);
                if timed_out {
                  drop(p);
                  flush_now(&mut state, &mut dirty_since, &mut writes_since_check, false);
                  p = lock(&worker_q.park);
                }
              }
            }

            let mut batch_dirty = false;
            while mask != 0 {
              let idx = mask.trailing_zeros() as usize;
              mask &= mask - 1;
              let low_budget = is_closed
                || !pending_flushes.is_empty()
                || has_waiters
                || worker_q.waiters_full.0.load(Ordering::Relaxed) > 0
                || worker_q.used_items.0.load(Ordering::Relaxed) > worker_q.cap / 2
                || worker_q.used_bytes.0.load(Ordering::Relaxed) > worker_q.max_bytes / 2;
              let (batch_items, batch_bytes, unused_items, unused_bytes) = {
                let mut s = lock(&worker_q.shards[idx].0);
                let (ui, ub) = if low_budget { (std::mem::take(&mut s.avail_items), std::mem::take(&mut s.avail_bytes)) } else { (0, 0) };
                if s.queue.is_empty() {
                  (0, 0, ui, ub)
                } else {
                  std::mem::swap(&mut s.queue, &mut local);
                  if !s.encoded_bytes.is_empty() {
                    std::mem::swap(&mut s.encoded_bytes, &mut local_bytes);
                  }
                  let bi = local.len();
                  let bb = std::mem::take(&mut s.queued_bytes);
                  (bi, bb, ui, ub)
                }
              };
              if batch_items == 0 {
                if unused_items > 0 || unused_bytes > 0 {
                  worker_q.release_budget(unused_items, unused_bytes);
                }
                continue;
              }
              let (defer_items, defer_bytes) = if (unused_items > 0 || unused_bytes > 0) && worker_q.waiters_full.0.load(Ordering::Relaxed) > 0 {
                worker_q.release_budget(unused_items, unused_bytes);
                (0, 0)
              } else {
                (unused_items, unused_bytes)
              };
              let mut drain = local.drain(..);
              while let Some(QueuedRecord { payload, mut err_gen, extra }) = drain.next() {
                let mut merged = 1u32;
                let payload = match payload {
                  RecordPayload::Encoded { start, mut end, ts, is_stderr } => {
                    let (bucket_ms, mut headroom) = coalesce_budget(&state, ts, end - start);
                    if headroom > 0 {
                      let (bucket_start, bucket_end) = ts.checked_div(bucket_ms).map_or((0, u64::MAX), |b| (b.saturating_mul(bucket_ms), b.saturating_add(1).saturating_mul(bucket_ms)));
                      while let Some(QueuedRecord { payload: RecordPayload::Encoded { start: ns, end: ne, ts: nts, is_stderr: nerr }, err_gen: ng, extra: next_extra }) = drain.as_slice().first() {
                        let nlen = (*ne - *ns) as u64;
                        if *ns == end && *nerr == is_stderr && extra.same_target(next_extra) && nlen <= headroom && (bucket_ms == 0 || (*nts >= bucket_start && *nts < bucket_end)) {
                          end = *ne;
                          headroom -= nlen;
                          err_gen = *ng;
                          merged = merged.wrapping_add(1);
                          let _ = drain.next();
                        } else {
                          break;
                        }
                      }
                    }
                    RecordPayload::Encoded { start, end, ts, is_stderr }
                  }
                  other => other,
                };
                on_write(&mut state, payload, &local_bytes, err_gen, extra);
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
              drop(drain);
              local_bytes.clear();
              worker_q.release_budget(batch_items + defer_items, batch_bytes + defer_bytes);
            }

            if !pending_flushes.is_empty() {
              flush_now(&mut state, &mut dirty_since, &mut writes_since_check, true);
              batch_dirty = false;
              for ack in pending_flushes.drain(..) {
                let _ = ack.send(());
              }
            }
            if is_closed {
              break 'worker;
            }
            if batch_dirty && dirty_since.is_none() {
              dirty_since = Some(Instant::now());
            }
            for _ in 0..256 {
              if worker_q.urgent.load(Ordering::Acquire) {
                break;
              }
              std::hint::spin_loop();
            }
          }
          on_flush(&mut state, true);
          {
            let mut p = lock(&worker_q.park);
            p.closed = true;
            worker_q.closed.store(true, Ordering::SeqCst);
            for ack in p.flushes.drain(..) {
              let _ = ack.send(());
            }
            worker_q.not_full.notify_all();
          }
        })
        .map_err(|e| format!("failed to spawn {name} worker: {e}"))?;
      Ok(Self { q, join: Mutex::new(Some(handle)) })
    }
    #[inline]
    fn send_with(&self, payload_bytes: usize, mut make_rec: impl FnMut(&mut Vec<u8>) -> QueuedRecord<P>, ctx: &SendCtx<'_>) -> Result<(), String> {
      let shard_idx = producer_shard_idx();
      loop {
        let outcome = {
          let mut s = lock(&self.q.shards[shard_idx].0);
          if self.q.closed.load(Ordering::Acquire) || ctx.is_closed() {
            self.q.release_unused_if_empty(&mut s);
            return ctx.fail("worker disconnected");
          }
          let is_oversized = payload_bytes > self.q.max_bytes;
          let have_budget = if is_oversized {
            if ctx.mode == BackpressureMode::Block {
              self.q.release_unused_if_empty(&mut s);
              self.q.try_reserve_oversized_empty(payload_bytes)
            } else {
              false
            }
          } else {
            self.q.ensure_budget_locked(&mut s, payload_bytes)
          };
          if !have_budget {
            self.q.release_unused_if_empty(&mut s);
            if ctx.mode == BackpressureMode::Lossy {
              ctx.dropped.fetch_add(1, Ordering::Relaxed);
              return ctx.fail("queue full; record dropped");
            }
            None
          } else {
            if !is_oversized {
              s.avail_items -= 1;
              s.avail_bytes -= payload_bytes;
            }
            if s.encoded_bytes.capacity() == 0 && payload_bytes <= INLINE_ENCODE_THRESHOLD {
              s.encoded_bytes.reserve(self.q.shard_arena_cap);
            }
            let rec = make_rec(&mut s.encoded_bytes);
            let was_empty = s.queue.is_empty();
            s.queue.push(rec);
            s.queued_bytes = s.queued_bytes.saturating_add(payload_bytes);
            if was_empty {
              self.q.non_empty_mask.0.fetch_or(1u64 << shard_idx, Ordering::SeqCst);
            }
            Some(was_empty && self.q.worker_sleeping.0.load(Ordering::SeqCst))
          }
        };
        if let Some(wake) = outcome {
          if wake {
            self.q.wake_worker();
          }
          return Ok(());
        }
        // BackpressureMode::Block slow path: wait until capacity frees or exporter/worker closes.
        let mut p = lock(&self.q.park);
        self.q.waiters_full.0.fetch_add(1, Ordering::SeqCst);
        let disconnected = loop {
          if p.closed || self.q.closed.load(Ordering::SeqCst) || ctx.is_closed() {
            break true;
          }
          let ui = self.q.used_items.0.load(Ordering::SeqCst);
          let ub = self.q.used_bytes.0.load(Ordering::SeqCst);
          let can_try = if payload_bytes > self.q.max_bytes { ui == 0 && ub == 0 } else { ui < self.q.cap && !self.q.bytes_full(ub, payload_bytes) };
          if can_try {
            break false;
          }
          self.q.urgent.store(true, Ordering::Release);
          self.q.not_empty.notify_one();
          p = self.q.not_full.wait(p).unwrap_or_else(|e| e.into_inner());
        };
        self.q.waiters_full.0.fetch_sub(1, Ordering::SeqCst);
        drop(p);
        if disconnected {
          return ctx.fail("worker disconnected");
        }
      }
    }
    #[cold]
    fn try_lossy_fast_reject(&self, ctx: &SendCtx<'_>) -> Option<&'static str> {
      if self.q.closed.load(Ordering::Acquire) || ctx.is_closed() {
        return Some("worker disconnected");
      }
      let shard_idx = producer_shard_idx();
      let s = lock(&self.q.shards[shard_idx].0);
      if self.q.closed.load(Ordering::Acquire) || ctx.is_closed() {
        return Some("worker disconnected");
      }
      let items_full = s.avail_items == 0 && self.q.used_items.0.load(Ordering::Acquire) >= self.q.cap;
      let bytes_full = s.avail_bytes == 0 && self.q.used_bytes.0.load(Ordering::Acquire) >= self.q.max_bytes;
      if items_full || bytes_full {
        ctx.dropped.fetch_add(1, Ordering::Relaxed);
        Some("queue full; record dropped")
      } else {
        None
      }
    }
    fn flush_blocking(&self) {
      let (ack_tx, ack_rx) = std_mpsc::sync_channel(1);
      let pushed = {
        let mut p = lock(&self.q.park);
        if p.closed {
          false
        } else {
          p.flushes.push(ack_tx);
          self.q.urgent.store(true, Ordering::SeqCst);
          self.q.not_empty.notify_one();
          true
        }
      };
      if pushed {
        let _ = ack_rx.recv();
      } else {
        drop(lock(&self.join));
      }
    }
    fn wake_full_waiters(&self) {
      self.q.wake_full_waiters();
    }
    fn shutdown_blocking(&self) {
      {
        let mut p = lock(&self.q.park);
        if !p.closed {
          p.closed = true;
          self.q.closed.store(true, Ordering::SeqCst);
          self.q.urgent.store(true, Ordering::SeqCst);
          self.q.not_empty.notify_one();
          self.q.not_full.notify_all();
        }
      }
      if let Some(handle) = lock(&self.join).take() {
        let _ = handle.join();
      }
    }
  }

  struct SendCtx<'a> {
    mode: BackpressureMode,
    dropped: &'a AtomicU64,
    last_error: &'a ErrorSlot,
    label: &'a str,
    closed: Option<&'a AtomicU8>,
  }
  impl SendCtx<'_> {
    #[inline]
    fn is_closed(&self) -> bool {
      self.closed.is_some_and(|c| (c.load(Ordering::Acquire) & STATE_CLOSED) != 0)
    }
    #[cold]
    fn fail(&self, suffix: &str) -> Result<(), String> {
      let static_kind = match (self.label, suffix) {
        ("console exporter", "queue full; record dropped") => 1,
        ("console exporter", "worker disconnected") => 2,
        ("file exporter", "queue full; record dropped") => 3,
        ("file exporter", "worker disconnected") => 4,
        _ => 0,
      };
      if let Some(msg) = (static_kind as usize).checked_sub(1).and_then(|i| STATIC_ERRS.get(i)) {
        self.last_error.set_static_err(static_kind);
        return Err((*msg).to_owned());
      }
      let err = format!("{} {suffix}", self.label);
      self.last_error.set_err(err.clone());
      Err(err)
    }
  }

  #[inline]
  fn send_encoded<P: Copy + Send + 'static>(w: &WorkerHandle<P>, bytes: &[u8], ts: u64, is_stderr: bool, extra: P, ctx: &SendCtx<'_>) -> Result<(), String> {
    let err_gen = ctx.last_error.epoch_relaxed();
    let len = bytes.len();
    let mut staged = (len > INLINE_ENCODE_THRESHOLD && (ctx.mode == BackpressureMode::Block || len <= w.q.max_bytes)).then(|| Box::<[u8]>::from(bytes));
    w.send_with(
      len,
      |buf| {
        let payload = if len <= INLINE_ENCODE_THRESHOLD && len <= buf.capacity().saturating_sub(buf.len()) {
          let start = buf.len();
          buf.extend_from_slice(bytes);
          RecordPayload::Encoded { start, end: buf.len(), ts, is_stderr }
        } else {
          RecordPayload::OwnedEncoded { bytes: staged.take().unwrap_or_else(|| Box::from(bytes)), ts, is_stderr }
        };
        QueuedRecord { payload, err_gen, extra }
      },
      ctx,
    )
  }

  fn enqueue_record<'a, P: Copy + Send + 'static>(
    init: impl FnOnce() -> &'a Result<WorkerHandle<P>, String>, msg: &Arc<Message>, opts: FormatOptions, is_stderr: bool, extra: P, ctx: SendCtx<'_>,
  ) -> Result<(), String> {
    let w = match init() {
      Ok(w) => w,
      Err(err) => {
        ctx.last_error.set_err(err.clone());
        return Err(err.clone());
      }
    };
    if ctx.mode == BackpressureMode::Lossy
      && (w.q.used_items.0.load(Ordering::Relaxed) >= w.q.cap || w.q.used_bytes.0.load(Ordering::Relaxed) >= w.q.max_bytes)
      && let Some(suffix) = w.try_lossy_fast_reject(&ctx)
    {
      return ctx.fail(suffix);
    }
    let mut encoded = false;
    with_encoded_record(opts, msg, |bytes| {
      encoded = true;
      send_encoded(w, bytes, msg.ts, is_stderr, extra, &ctx)
    })
    .inspect_err(|err| {
      if !encoded {
        ctx.last_error.set_err(err.clone());
      }
    })
  }

  struct SlotRegistry {
    slots: Vec<Option<(u32, Arc<ErrorSlot>)>>,
    free: Vec<u32>,
    dead: Vec<u32>,
    next_gen: u32,
  }
  static STDIO_SLOTS: OnceLock<Mutex<SlotRegistry>> = OnceLock::new();
  static STDIO_SLOTS_DIRTY: AtomicBool = AtomicBool::new(false);

  fn stdio_slots() -> &'static Mutex<SlotRegistry> {
    STDIO_SLOTS.get_or_init(|| Mutex::new(SlotRegistry { slots: Vec::new(), free: Vec::new(), dead: Vec::new(), next_gen: 1 }))
  }
  fn register_stdio_slot(slot: Arc<ErrorSlot>) -> u64 {
    let mut reg = lock(stdio_slots());
    let slot_gen = reg.next_gen;
    reg.next_gen = reg.next_gen.wrapping_add(1).max(1);
    let idx = if let Some(idx) = reg.free.pop() {
      reg.slots[idx as usize] = Some((slot_gen, slot));
      idx
    } else {
      let idx = reg.slots.len() as u32;
      reg.slots.push(Some((slot_gen, slot)));
      idx
    };
    (u64::from(slot_gen) << 32) | u64::from(idx)
  }
  fn unregister_stdio_slot(key: u64) {
    let idx = key as u32;
    let slot_gen = (key >> 32) as u32;
    let mut reg = lock(stdio_slots());
    if let Some(entry) = reg.slots.get_mut(idx as usize)
      && entry.as_ref().is_some_and(|(g, _)| *g == slot_gen)
    {
      *entry = None;
      reg.free.push(idx);
      reg.dead.push(idx);
      STDIO_SLOTS_DIRTY.store(true, Ordering::Release);
    }
  }
  #[cold]
  fn lookup_stdio_slot(key: u64) -> Option<(u32, Arc<ErrorSlot>)> {
    let idx = key as u32 as usize;
    let slot_gen = (key >> 32) as u32;
    let reg = lock(stdio_slots());
    reg.slots.get(idx).and_then(|e| e.as_ref()).filter(|(g, _)| *g == slot_gen).map(|(g, s)| (*g, Arc::clone(s)))
  }

  struct ConsoleSink {
    out: BufWriter<io::Stdout>,
    err: BufWriter<io::Stderr>,
    slots: Vec<Option<(u32, Arc<ErrorSlot>, u8)>>,
    out_pending: Vec<u32>,
    err_pending: Vec<u32>,
  }
  impl ConsoleSink {
    fn stdio() -> Self {
      Self { out: BufWriter::with_capacity(64 * 1024, io::stdout()), err: BufWriter::with_capacity(64 * 1024, io::stderr()), slots: Vec::new(), out_pending: Vec::new(), err_pending: Vec::new() }
    }
    #[inline]
    fn resolve_slot(&mut self, key: u64) -> Option<(&Arc<ErrorSlot>, &mut u8)> {
      let idx = key as u32 as usize;
      let slot_gen = (key >> 32) as u32;
      let hit = self.slots.get(idx).and_then(|e| e.as_ref()).is_some_and(|(g, _, _)| *g == slot_gen);
      if !hit {
        self.sync_slot(idx, key);
      }
      self.slots.get_mut(idx).and_then(|e| e.as_mut()).filter(|(g, _, _)| *g == slot_gen).map(|(_, s, p)| (&*s, p))
    }
    #[cold]
    fn sync_slot(&mut self, idx: usize, key: u64) {
      if let Some((slot_gen, slot)) = lookup_stdio_slot(key) {
        if self.slots.len() <= idx {
          self.slots.resize_with(idx + 1, || None);
        }
        self.slots[idx] = Some((slot_gen, slot, 0));
      }
    }
    fn write_raw(&mut self, buf: &[u8], stderr: bool, key: u64, err_gen: u32) {
      let res = if stderr { self.err.write_all(buf) } else { self.out.write_all(buf) };
      let idx = key as u32;
      let bit = if stderr { SLOT_ERR_PENDING } else { SLOT_OUT_PENDING };
      let mut push_pending = false;
      if let Some((slot, pending)) = self.resolve_slot(key) {
        match res {
          Ok(()) => {
            slot.clear_if_epoch(err_gen);
            if (*pending & bit) == 0 {
              *pending |= bit;
              push_pending = true;
            }
          }
          Err(e) => slot.set_err(e.to_string()),
        }
      }
      if push_pending {
        if stderr {
          self.err_pending.push(idx);
        } else {
          self.out_pending.push(idx);
        }
      }
    }
    fn flush_stream<W: Write>(writer: &mut BufWriter<W>, slots: &mut [Option<(u32, Arc<ErrorSlot>, u8)>], pending_ids: &mut Vec<u32>, bit: u8) {
      if !pending_ids.is_empty() {
        let err = writer.flush().err().map(|e| e.to_string());
        for idx in pending_ids.drain(..) {
          if let Some(Some((_, slot, pending))) = slots.get_mut(idx as usize) {
            *pending &= !bit;
            if let Some(ref msg) = err {
              slot.set_err(msg.clone());
            }
          }
        }
      }
    }
    fn flush_dirty(&mut self) {
      Self::flush_stream(&mut self.out, &mut self.slots, &mut self.out_pending, SLOT_OUT_PENDING);
      Self::flush_stream(&mut self.err, &mut self.slots, &mut self.err_pending, SLOT_ERR_PENDING);
      if STDIO_SLOTS_DIRTY.swap(false, Ordering::Acquire) {
        self.reap_dead_slots();
      }
    }
    #[cold]
    fn reap_dead_slots(&mut self) {
      let dead: Vec<u32> = {
        let mut reg = lock(stdio_slots());
        std::mem::take(&mut reg.dead)
      };
      for idx in dead {
        if let Some(entry) = self.slots.get_mut(idx as usize)
          && entry.as_ref().is_some_and(|(_, _, p)| *p == 0)
        {
          *entry = None;
        }
      }
    }
  }

  static STDIO_WORKER: OnceLock<Result<WorkerHandle<u64>, String>> = OnceLock::new();
  fn stdio_worker() -> &'static Result<WorkerHandle<u64>, String> {
    STDIO_WORKER.get_or_init(|| {
      WorkerHandle::spawn_sink(
        "cordis-console-0",
        DEFAULT_QUEUE_CAPACITY,
        DEFAULT_QUEUE_MAX_BYTES,
        |_, _, _| (0, u64::MAX),
        ConsoleSink::stdio(),
        |sink, payload, encoded_bytes, err_gen, key| {
          let (_ts, is_stderr, buf) = payload.parts(encoded_bytes);
          sink.write_raw(buf, is_stderr, key, err_gen);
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
    dropped: AtomicU64,
    closed: AtomicBool,
    init: Mutex<Option<S>>,
    worker: OnceLock<Result<WorkerHandle<()>, String>>,
  }
  impl<S: Send + 'static> LazyWorker<S> {
    pub(crate) fn new(thread_name: &'static str, label: &'static str, queue_capacity: usize, queue_max_bytes: usize, backpressure: BackpressureMode, state: S) -> Self {
      Self { thread_name, label, queue_capacity, queue_max_bytes, backpressure, dropped: AtomicU64::new(0), closed: AtomicBool::new(false), init: Mutex::new(Some(state)), worker: OnceLock::new() }
    }
    fn disconnected_err(&self) -> String {
      format!("{} worker disconnected", self.label)
    }
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn write_record<C, W, F>(
      &self, msg: &Arc<Message>, opts: FormatOptions, is_stderr: bool, last_error: &Arc<ErrorSlot>, mut coalesce_budget: C, mut on_write: W, mut on_flush: F,
    ) -> Result<(), String>
    where
      C: FnMut(&S, u64, usize) -> (u64, u64) + Send + 'static,
      W: FnMut(&mut S, &mut bool, u64, bool, &[u8]) -> Result<(), String> + Send + 'static,
      F: FnMut(&mut S) -> io::Result<()> + Send + 'static,
    {
      if self.closed.load(Ordering::Acquire) {
        let err = self.disconnected_err();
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
                return Err(self.disconnected_err());
              }
              init.take().ok_or_else(|| self.disconnected_err())?
            };
            let (w_slot, f_slot) = (Arc::clone(last_error), Arc::clone(last_error));
            WorkerHandle::spawn_sink(
              self.thread_name,
              self.queue_capacity,
              self.queue_max_bytes,
              move |(state, _dirty), ts, len| coalesce_budget(state, ts, len),
              (state, false),
              move |(state, dirty), payload, encoded_bytes, err_gen, ()| {
                let (ts, is_stderr, buf) = payload.parts(encoded_bytes);
                match on_write(state, dirty, ts, is_stderr, buf) {
                  Ok(()) => w_slot.clear_if_epoch(err_gen),
                  Err(e) => w_slot.set_err(e),
                }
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
        is_stderr,
        (),
        SendCtx { mode: self.backpressure, dropped: &self.dropped, last_error, label: self.label, closed: None },
      )
    }
    pub(crate) fn dropped_count(&self) -> u64 {
      self.dropped.load(Ordering::Relaxed)
    }
    pub(crate) fn flush(&self) {
      if let Some(Ok(w)) = self.worker.get() {
        w.flush_blocking();
      }
    }
    pub(crate) fn shutdown(&self) {
      self.closed.store(true, Ordering::Release);
      let _ = lock(&self.init).take();
      if let Ok(w) = self.worker.get_or_init(|| Err(self.disconnected_err())) {
        w.shutdown_blocking();
      }
    }
  }

  #[cold]
  fn init_shared_slot(state: &AtomicU8, slot_key: &AtomicU64, last_error: &Arc<ErrorSlot>) -> Option<u64> {
    if (state.load(Ordering::Acquire) & STATE_CLOSED) != 0 {
      return None;
    }
    let existing = slot_key.load(Ordering::Acquire);
    if existing != 0 {
      let prev = state.fetch_or(STATE_WROTE, Ordering::AcqRel);
      return ((prev & STATE_CLOSED) == 0).then_some(existing);
    }
    let new_key = register_stdio_slot(Arc::clone(last_error));
    match slot_key.compare_exchange(0, new_key, Ordering::AcqRel, Ordering::Acquire) {
      Ok(_) => {
        let prev = state.fetch_or(STATE_WROTE, Ordering::AcqRel);
        if (prev & STATE_CLOSED) != 0 {
          if slot_key.compare_exchange(new_key, 0, Ordering::AcqRel, Ordering::Relaxed).is_ok() {
            unregister_stdio_slot(new_key);
          }
          return None;
        }
        Some(new_key)
      }
      Err(winner) => {
        unregister_stdio_slot(new_key);
        let prev = state.fetch_or(STATE_WROTE, Ordering::AcqRel);
        ((prev & STATE_CLOSED) == 0).then_some(winner)
      }
    }
  }

  enum ConsoleWorker {
    Shared { state: AtomicU8, slot_key: AtomicU64, dropped: CachePadded<AtomicU64> },
    Dedicated(Box<LazyWorker<ConsoleSink>>),
  }
  pub(super) struct ConsoleBackend(ConsoleWorker);
  impl ConsoleBackend {
    pub(super) fn stdio(queue_capacity: usize, queue_max_bytes: usize, backpressure: BackpressureMode) -> Self {
      Self(if queue_capacity == DEFAULT_QUEUE_CAPACITY && queue_max_bytes == DEFAULT_QUEUE_MAX_BYTES {
        ConsoleWorker::Shared { state: AtomicU8::new(0), slot_key: AtomicU64::new(0), dropped: CachePadded(AtomicU64::new(0)) }
      } else {
        ConsoleWorker::Dedicated(Box::new(LazyWorker::new("cordis-console", "console exporter", queue_capacity, queue_max_bytes, backpressure, ConsoleSink::stdio())))
      })
    }
    pub(super) fn write_record(&self, msg: &Arc<Message>, opts: FormatOptions, mode: BackpressureMode, stream: ConsoleStream, last_error: &Arc<ErrorSlot>) -> Result<(), String> {
      let is_stderr = route_to_stderr(msg.kind, stream);
      match &self.0 {
        ConsoleWorker::Shared { state, slot_key, dropped } => {
          let st = state.load(Ordering::Acquire);
          if (st & STATE_CLOSED) != 0 {
            let err = "console exporter worker disconnected".to_owned();
            last_error.set_err(err.clone());
            return Err(err);
          }
          let key = if st == STATE_WROTE {
            let k = slot_key.load(Ordering::Acquire);
            if k != 0 {
              k
            } else {
              match init_shared_slot(state, slot_key, last_error) {
                Some(k) => k,
                None => {
                  let err = "console exporter worker disconnected".to_owned();
                  last_error.set_err(err.clone());
                  return Err(err);
                }
              }
            }
          } else {
            match init_shared_slot(state, slot_key, last_error) {
              Some(k) => k,
              None => {
                let err = "console exporter worker disconnected".to_owned();
                last_error.set_err(err.clone());
                return Err(err);
              }
            }
          };
          enqueue_record(stdio_worker, msg, opts, is_stderr, key, SendCtx { mode, dropped: &dropped.0, last_error, label: "console exporter", closed: Some(state) })
        }
        ConsoleWorker::Dedicated(worker) => worker.write_record(
          msg,
          opts,
          is_stderr,
          last_error,
          |_, _, _| (0, u64::MAX),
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
        ConsoleWorker::Shared { dropped, .. } => dropped.0.load(Ordering::Relaxed),
        ConsoleWorker::Dedicated(worker) => worker.dropped_count(),
      }
    }
    pub(super) fn flush(&self) {
      match &self.0 {
        ConsoleWorker::Shared { state, .. } => {
          if (state.load(Ordering::Acquire) & STATE_WROTE) != 0
            && let Some(Ok(w)) = STDIO_WORKER.get()
          {
            w.flush_blocking();
          }
        }
        ConsoleWorker::Dedicated(worker) => worker.flush(),
      }
    }
    pub(super) fn shutdown(&self) {
      match &self.0 {
        ConsoleWorker::Shared { state, slot_key, .. } => {
          let prev = state.fetch_or(STATE_CLOSED, Ordering::SeqCst);
          if let Some(Ok(w)) = STDIO_WORKER.get() {
            w.wake_full_waiters();
            if (prev & STATE_WROTE) != 0 {
              w.flush_blocking();
            }
          }
          let key = slot_key.swap(0, Ordering::AcqRel);
          if key != 0 {
            unregister_stdio_slot(key);
          }
        }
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
  pub fn shutdown(&self) {
    self.shutdown_sink();
  }
  fn write_record(&self, msg: &Arc<Message>, opts: FormatOptions) -> Result<(), String> {
    self.backend.write_record(msg, opts, self.config.backpressure, self.config.stream, &self.last_error)
  }
  fn flush_sink(&self) {
    self.backend.flush();
  }
  fn shutdown_sink(&self) {
    self.backend.shutdown();
  }
}
impl_sink_exporter!(ConsoleExporter);
