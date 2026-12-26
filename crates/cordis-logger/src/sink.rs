use std::collections::HashMap;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU8, AtomicU32, Ordering};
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

const STATIC_ERRS: [&str; 4] = ["console exporter queue full; record dropped", "console exporter worker disconnected", "file exporter queue full; record dropped", "file exporter worker disconnected"];

#[derive(Default)]
pub(crate) struct ErrorSlot {
  // Even = no error active; Odd = error active.
  epoch: AtomicU32,
  // 0 = dynamic error in `err`; 1..=4 = STATIC_ERRS[kind - 1].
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
    let kind = self.static_kind.load(Ordering::Relaxed) as usize;
    if let Some(msg) = kind.checked_sub(1).and_then(|i| STATIC_ERRS.get(i)) {
      return Some((*msg).to_owned());
    }
    g.clone()
  }
  #[inline]
  #[cfg(not(target_arch = "wasm32"))]
  fn epoch_relaxed(&self) -> u32 {
    self.epoch.load(Ordering::Relaxed)
  }
  #[cold]
  pub(crate) fn set_err(&self, err: String) {
    let mut g = lock(&self.err);
    *g = Some(err);
    self.static_kind.store(0, Ordering::Release);
    let cur = self.epoch.load(Ordering::Relaxed);
    let next = if (cur & 1) == 0 { cur.wrapping_add(1) } else { cur.wrapping_add(2) };
    self.epoch.store(next, Ordering::Release);
  }
  #[inline]
  #[cfg(not(target_arch = "wasm32"))]
  pub(crate) fn set_static_err(&self, kind: u8) {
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
  pub(crate) fn clear_if_epoch(&self, expected_epoch: u32) {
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
        self.static_kind.store(0, Ordering::Release);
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
  use std::collections::HashMap;
  use std::io::{self, BufWriter, Write};
  use std::sync::atomic::{AtomicU64, AtomicUsize};
  use std::sync::{Condvar, OnceLock, mpsc as std_mpsc};
  use std::thread;
  use std::time::{Duration, Instant};

  use super::*;

  const INLINE_ENCODE_THRESHOLD: usize = 4 * 1024;
  const INLINE_ARENA_MAX_CAP: usize = 256 * 1024;
  const WORKER_FLUSH_INTERVAL: Duration = Duration::from_millis(50);
  const MAX_SHARDS: usize = 16;
  const CREDIT_RECORDS_BATCH: usize = 32;
  const CREDIT_BYTES_BATCH: usize = 16 * 1024;

  thread_local! {
    static SHARD_IDX: Cell<usize> = const { Cell::new(usize::MAX) };
  }

  #[cold]
  fn init_thread_shard(cell: &Cell<usize>) -> usize {
    static NEXT_SHARD: AtomicUsize = AtomicUsize::new(0);
    let idx = NEXT_SHARD.fetch_add(1, Ordering::Relaxed) & (MAX_SHARDS - 1);
    cell.set(idx);
    idx
  }

  #[inline]
  fn thread_shard(mask: usize) -> usize {
    if mask == 0 {
      return 0;
    }
    SHARD_IDX
      .try_with(|c| {
        let idx = c.get();
        if idx != usize::MAX { idx } else { init_thread_shard(c) }
      })
      .unwrap_or(0)
      & mask
  }

  pub(crate) enum RecordPayload {
    Encoded { start: usize, end: usize, ts: u64, is_stderr: bool },
    OwnedEncoded { bytes: Box<[u8]>, ts: u64, is_stderr: bool },
  }
  impl RecordPayload {
    #[inline]
    pub(crate) fn parts<'a>(&'a self, encoded: &'a [u8]) -> (u64, bool, &'a [u8]) {
      match self {
        Self::Encoded { start, end, ts, is_stderr } => (*ts, *is_stderr, &encoded[*start..*end]),
        Self::OwnedEncoded { bytes, ts, is_stderr } => (*ts, *is_stderr, bytes),
      }
    }
  }

  pub(crate) struct WriteEntry {
    pub(crate) payload: RecordPayload,
    pub(crate) err_gen: u32,
    pub(crate) slot_idx: u16,
  }

  pub(crate) trait SlotItem: Send + 'static {
    fn push_slot(slots: &mut Vec<Self>, item: &Self) -> u16
    where
      Self: Sized;
  }
  impl SlotItem for () {
    #[inline]
    fn push_slot(_slots: &mut Vec<Self>, _item: &Self) -> u16 {
      0
    }
  }
  impl SlotItem for Arc<ErrorSlot> {
    #[inline]
    fn push_slot(slots: &mut Vec<Self>, item: &Self) -> u16 {
      if let Some(last) = slots.last()
        && Arc::ptr_eq(last, item)
      {
        return (slots.len() - 1) as u16;
      }
      if let Some(pos) = slots.iter().position(|s| Arc::ptr_eq(s, item)) {
        return pos as u16;
      }
      let idx = slots.len();
      slots.push(Arc::clone(item));
      idx as u16
    }
  }

  #[repr(align(128))]
  struct CachePadded<T>(T);

  struct ShardState<P> {
    queue: Vec<WriteEntry>,
    encoded_bytes: Vec<u8>,
    slots: Vec<P>,
    credit_records: usize,
    credit_bytes: usize,
    queued_bytes: usize,
  }
  impl<P> ShardState<P> {
    fn new() -> Self {
      Self { queue: Vec::new(), encoded_bytes: Vec::new(), slots: Vec::new(), credit_records: 0, credit_bytes: 0, queued_bytes: 0 }
    }
    #[inline]
    fn reclaim_credits(&mut self, budget: &Budget) {
      let rec = std::mem::take(&mut self.credit_records);
      let bytes = std::mem::take(&mut self.credit_bytes);
      if rec > 0 {
        budget.avail_records.fetch_add(rec, Ordering::Release);
      }
      if bytes > 0 {
        budget.avail_bytes.fetch_add(bytes, Ordering::Release);
      }
    }
  }

  struct Budget {
    avail_records: AtomicUsize,
    avail_bytes: AtomicUsize,
  }
  impl Budget {
    #[inline]
    fn take_at_least(atom: &AtomicUsize, min: usize, want: usize) -> Option<usize> {
      if min == 0 && want == 0 {
        return Some(0);
      }
      let target = want.max(min);
      let mut granted = 0usize;
      let res = atom.try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
        if cur < min {
          return None;
        }
        let g = cur.min(target);
        granted = g;
        Some(cur - g)
      });
      res.ok().map(|_| granted)
    }
  }

  struct WakeState {
    closed: bool,
    worker_waiting: bool,
    flush_waiters: Vec<std_mpsc::SyncSender<()>>,
  }

  struct SharedQueue<P> {
    cap: usize,
    max_bytes: usize,
    shard_mask: usize,
    shard_arena_cap: usize,
    shards: Box<[CachePadded<Mutex<ShardState<P>>>]>,
    budget: CachePadded<Budget>,
    active_shards: CachePadded<AtomicU64>,
    worker_sleeping: CachePadded<AtomicBool>,
    closed: CachePadded<AtomicBool>,
    urgent: CachePadded<AtomicBool>,
    wake_state: CachePadded<Mutex<WakeState>>,
    not_empty: Condvar,
    block_waiters: CachePadded<AtomicUsize>,
    block_mu: CachePadded<Mutex<()>>,
    not_full: Condvar,
  }
  impl<P> SharedQueue<P> {
    fn new(cap: usize, max_bytes: usize) -> Self {
      let cap = cap.max(1);
      let max_bytes = max_bytes.max(1);
      let num_shards = if cap >= 256 && max_bytes >= 64 * 1024 { MAX_SHARDS } else { 1 };
      let shard_arena_cap = if num_shards == 1 { max_bytes.min(INLINE_ARENA_MAX_CAP) } else { (max_bytes / num_shards).min(INLINE_ARENA_MAX_CAP) };
      let shards = (0..num_shards).map(|_| CachePadded(Mutex::new(ShardState::new()))).collect();
      Self {
        cap,
        max_bytes,
        shard_mask: num_shards - 1,
        shard_arena_cap,
        shards,
        budget: CachePadded(Budget { avail_records: AtomicUsize::new(cap), avail_bytes: AtomicUsize::new(max_bytes) }),
        active_shards: CachePadded(AtomicU64::new(0)),
        worker_sleeping: CachePadded(AtomicBool::new(false)),
        closed: CachePadded(AtomicBool::new(false)),
        urgent: CachePadded(AtomicBool::new(false)),
        wake_state: CachePadded(Mutex::new(WakeState { closed: false, worker_waiting: false, flush_waiters: Vec::new() })),
        not_empty: Condvar::new(),
        block_waiters: CachePadded(AtomicUsize::new(0)),
        block_mu: CachePadded(Mutex::new(())),
        not_full: Condvar::new(),
      }
    }
    #[inline]
    fn multi_shard(&self) -> bool {
      self.shard_mask != 0
    }
    #[inline]
    fn reserve_in_shard(&self, s: &mut ShardState<P>, payload_bytes: usize) -> bool {
      if s.credit_records >= 1 && s.credit_bytes >= payload_bytes {
        s.credit_records -= 1;
        s.credit_bytes -= payload_bytes;
        return true;
      }
      self.reserve_in_shard_slow(s, payload_bytes)
    }
    #[cold]
    fn reserve_in_shard_slow(&self, s: &mut ShardState<P>, payload_bytes: usize) -> bool {
      let need_rec = usize::from(s.credit_records == 0);
      let need_bytes = payload_bytes.saturating_sub(s.credit_bytes);
      let batch = self.multi_shard() && self.block_waiters.0.load(Ordering::Relaxed) == 0;
      let want_rec = if batch && need_rec > 0 {
        let avail = self.budget.0.avail_records.load(Ordering::Relaxed);
        if avail >= 256 { CREDIT_RECORDS_BATCH } else { need_rec }
      } else {
        need_rec
      };
      let want_bytes = if batch && need_bytes > 0 {
        let avail = self.budget.0.avail_bytes.load(Ordering::Relaxed);
        if avail >= 256 * 1024 { need_bytes.max(CREDIT_BYTES_BATCH) } else { need_bytes }
      } else {
        need_bytes
      };
      let got_rec = match Budget::take_at_least(&self.budget.0.avail_records, need_rec, want_rec) {
        Some(g) => g,
        None => return false,
      };
      let got_bytes = match Budget::take_at_least(&self.budget.0.avail_bytes, need_bytes, want_bytes) {
        Some(g) => g,
        None => {
          if got_rec > 0 {
            self.budget.0.avail_records.fetch_add(got_rec, Ordering::Release);
          }
          return false;
        }
      };
      s.credit_records = s.credit_records + got_rec - 1;
      s.credit_bytes = s.credit_bytes + got_bytes - payload_bytes;
      true
    }
    #[inline]
    fn try_claim_oversized_empty(&self) -> bool {
      if self.budget.0.avail_bytes.compare_exchange(self.max_bytes, 0, Ordering::AcqRel, Ordering::Acquire).is_err() {
        return false;
      }
      if self.budget.0.avail_records.compare_exchange(self.cap, self.cap - 1, Ordering::AcqRel, Ordering::Acquire).is_ok() {
        return true;
      }
      self.budget.0.avail_bytes.fetch_add(self.max_bytes, Ordering::Release);
      false
    }
    #[inline]
    fn mark_shard_active(&self, shard_idx: usize) {
      let prev = self.active_shards.0.fetch_or(1u64 << shard_idx, Ordering::SeqCst);
      if prev == 0 && self.worker_sleeping.0.load(Ordering::SeqCst) {
        self.wake_worker_if_sleeping();
      }
    }
    #[cold]
    fn wake_worker_if_sleeping(&self) {
      let wake = {
        let mut w = lock(&self.wake_state.0);
        let was = std::mem::take(&mut w.worker_waiting);
        if was {
          self.worker_sleeping.0.store(false, Ordering::Release);
        }
        was
      };
      if wake {
        self.not_empty.notify_one();
      }
    }
    #[inline]
    fn wake_block_waiters(&self) {
      let _g = lock(&self.block_mu.0);
      self.not_full.notify_all();
    }
    #[inline]
    fn notify_block_waiters_if_any(&self) {
      if self.block_waiters.0.load(Ordering::Acquire) > 0 {
        self.wake_block_waiters();
      }
    }
    fn reclaim_all_idle_credits(&self) {
      for shard in &self.shards {
        let mut s = lock(&shard.0);
        s.reclaim_credits(&self.budget.0);
      }
    }
    #[inline]
    fn release_batch(&self, records: usize, bytes: usize) {
      if records > 0 {
        self.budget.0.avail_records.fetch_add(records, Ordering::Release);
      }
      if bytes > 0 {
        self.budget.0.avail_bytes.fetch_add(bytes, Ordering::Release);
      }
    }
  }

  pub(crate) struct WorkerHandle<P = ()> {
    q: Arc<SharedQueue<P>>,
    join: Mutex<Option<thread::JoinHandle<()>>>,
  }
  impl<P: SlotItem> WorkerHandle<P> {
    fn spawn_sink<S: Send + 'static>(
      name: &str, cap: usize, max_bytes: usize, mut state: S, mut on_batch: impl FnMut(&mut S, &mut Vec<WriteEntry>, &[u8], &[P]) -> u32 + Send + 'static,
      mut on_flush: impl FnMut(&mut S, bool) + Send + 'static,
    ) -> Result<Self, String> {
      let q = Arc::new(SharedQueue::new(cap, max_bytes));
      let worker_q = Arc::clone(&q);
      let handle = thread::Builder::new()
        .name(name.to_owned())
        .spawn(move || {
          let mut local: Vec<WriteEntry> = Vec::with_capacity(worker_q.cap.min(1024));
          let mut local_bytes: Vec<u8> = Vec::with_capacity(worker_q.shard_arena_cap.min(64 * 1024));
          let mut local_slots: Vec<P> = Vec::new();
          let mut pending_flushes: Vec<std_mpsc::SyncSender<()>> = Vec::new();
          let mut dirty_since: Option<Instant> = None;
          let mut writes_since_check: u32 = 0;

          let mut drain_shard = |shard_idx: usize,
                                 local: &mut Vec<WriteEntry>,
                                 local_bytes: &mut Vec<u8>,
                                 local_slots: &mut Vec<P>,
                                 state: &mut S,
                                 dirty_since: &mut Option<Instant>,
                                 writes_since_check: &mut u32,
                                 batch_dirty: &mut bool,
                                 on_flush: &mut dyn FnMut(&mut S, bool)|
           -> usize {
            let (batch_records, batch_bytes) = {
              let mut s = lock(&worker_q.shards[shard_idx].0);
              let low_budget = worker_q.block_waiters.0.load(Ordering::Relaxed) > 0
                || worker_q.budget.0.avail_records.load(Ordering::Relaxed) < worker_q.cap / 2
                || worker_q.budget.0.avail_bytes.load(Ordering::Relaxed) < worker_q.max_bytes / 2;
              if low_budget {
                s.reclaim_credits(&worker_q.budget.0);
              }
              if s.queue.is_empty() {
                return 0;
              }
              std::mem::swap(&mut s.queue, local);
              std::mem::swap(&mut s.encoded_bytes, local_bytes);
              std::mem::swap(&mut s.slots, local_slots);
              let bytes = std::mem::take(&mut s.queued_bytes);
              (local.len(), bytes)
            };
            let wrote = on_batch(state, local, local_bytes, local_slots);
            local.clear();
            local_bytes.clear();
            local_slots.clear();
            worker_q.release_batch(batch_records, batch_bytes);
            worker_q.notify_block_waiters_if_any();
            if wrote > 0 {
              *batch_dirty = true;
              let prev_bucket = *writes_since_check >> 8;
              *writes_since_check = writes_since_check.wrapping_add(wrote);
              if (*writes_since_check >> 8) != prev_bucket {
                let now = Instant::now();
                match *dirty_since {
                  Some(since) if now.saturating_duration_since(since) >= WORKER_FLUSH_INTERVAL => {
                    on_flush(state, false);
                    *dirty_since = None;
                    *writes_since_check = 0;
                    *batch_dirty = false;
                  }
                  None => *dirty_since = Some(now),
                  Some(_) => {}
                }
              }
            }
            batch_records
          };

          'worker: loop {
            let mut mask = worker_q.active_shards.0.swap(0, Ordering::AcqRel);
            let mut do_flush = false;
            let mut closing = false;
            if worker_q.urgent.0.swap(false, Ordering::AcqRel) {
              let mut w = lock(&worker_q.wake_state.0);
              if !w.flush_waiters.is_empty() {
                std::mem::swap(&mut w.flush_waiters, &mut pending_flushes);
                do_flush = true;
              }
              closing = w.closed;
            }
            if mask == 0 && !do_flush && !closing && worker_q.block_waiters.0.load(Ordering::Acquire) == 0 {
              let mut w = lock(&worker_q.wake_state.0);
              loop {
                w.worker_waiting = true;
                worker_q.worker_sleeping.0.store(true, Ordering::SeqCst);
                mask = worker_q.active_shards.0.swap(0, Ordering::AcqRel);
                if !w.flush_waiters.is_empty() {
                  std::mem::swap(&mut w.flush_waiters, &mut pending_flushes);
                  do_flush = true;
                }
                closing = w.closed;
                if mask != 0 || do_flush || closing || worker_q.block_waiters.0.load(Ordering::Acquire) > 0 {
                  w.worker_waiting = false;
                  worker_q.worker_sleeping.0.store(false, Ordering::Release);
                  break;
                }
                let timed_out = if let Some(since) = dirty_since {
                  let rem = WORKER_FLUSH_INTERVAL.saturating_sub(since.elapsed());
                  if rem.is_zero() {
                    w.worker_waiting = false;
                    worker_q.worker_sleeping.0.store(false, Ordering::Release);
                    true
                  } else {
                    let (next_w, timeout_res) = worker_q.not_empty.wait_timeout(w, rem).unwrap_or_else(|e| e.into_inner());
                    w = next_w;
                    w.worker_waiting = false;
                    worker_q.worker_sleeping.0.store(false, Ordering::Release);
                    timeout_res.timed_out() && worker_q.active_shards.0.load(Ordering::Acquire) == 0 && w.flush_waiters.is_empty() && !w.closed
                  }
                } else {
                  w = worker_q.not_empty.wait(w).unwrap_or_else(|e| e.into_inner());
                  w.worker_waiting = false;
                  worker_q.worker_sleeping.0.store(false, Ordering::Release);
                  false
                };
                if timed_out {
                  drop(w);
                  on_flush(&mut state, false);
                  dirty_since = None;
                  writes_since_check = 0;
                  w = lock(&worker_q.wake_state.0);
                }
              }
            }

            let mut batch_dirty = false;
            let mut drained_total = 0usize;
            if do_flush || closing || worker_q.block_waiters.0.load(Ordering::Acquire) > 0 {
              // Sweep all shards so flush/shutdown/blocked writers observe a complete drain.
              let _ = worker_q.active_shards.0.swap(0, Ordering::AcqRel);
              for shard_idx in 0..worker_q.shards.len() {
                drained_total += drain_shard(shard_idx, &mut local, &mut local_bytes, &mut local_slots, &mut state, &mut dirty_since, &mut writes_since_check, &mut batch_dirty, &mut on_flush);
              }
              if worker_q.block_waiters.0.load(Ordering::Acquire) > 0 {
                worker_q.reclaim_all_idle_credits();
                worker_q.wake_block_waiters();
              }
            } else {
              while mask != 0 {
                let shard_idx = mask.trailing_zeros() as usize;
                mask &= mask - 1;
                drained_total += drain_shard(shard_idx, &mut local, &mut local_bytes, &mut local_slots, &mut state, &mut dirty_since, &mut writes_since_check, &mut batch_dirty, &mut on_flush);
              }
            }

            if do_flush {
              on_flush(&mut state, true);
              dirty_since = None;
              writes_since_check = 0;
              batch_dirty = false;
              for ack in pending_flushes.drain(..) {
                let _ = ack.send(());
              }
            }
            if closing {
              break 'worker;
            }
            if batch_dirty && dirty_since.is_none() {
              dirty_since = Some(Instant::now());
            }
            if drained_total < 64 {
              for _ in 0..256 {
                if worker_q.urgent.0.load(Ordering::Acquire) {
                  break;
                }
                std::hint::spin_loop();
              }
            }
          }
          on_flush(&mut state, true);
          worker_q.closed.0.store(true, Ordering::Release);
          worker_q.wake_block_waiters();
        })
        .map_err(|e| format!("failed to spawn {name} worker: {e}"))?;
      Ok(Self { q, join: Mutex::new(Some(handle)) })
    }

    #[inline]
    fn push_into_shard(&self, s: &mut ShardState<P>, rec: (&[u8], u64, bool, u32), extra: &P, staged: &mut Option<Box<[u8]>>, charged_bytes: usize) -> bool {
      let (bytes, ts, is_stderr, err_gen) = rec;
      let len = bytes.len();
      if s.encoded_bytes.capacity() == 0 && len <= INLINE_ENCODE_THRESHOLD && self.q.shard_arena_cap > 0 {
        s.encoded_bytes.reserve(self.q.shard_arena_cap.min(64 * 1024).max(len));
      }
      let payload = if len <= INLINE_ENCODE_THRESHOLD && s.encoded_bytes.len().saturating_add(len) <= self.q.shard_arena_cap {
        let start = s.encoded_bytes.len();
        s.encoded_bytes.extend_from_slice(bytes);
        RecordPayload::Encoded { start, end: s.encoded_bytes.len(), ts, is_stderr }
      } else {
        RecordPayload::OwnedEncoded { bytes: staged.take().unwrap_or_else(|| Box::from(bytes)), ts, is_stderr }
      };
      let slot_idx = P::push_slot(&mut s.slots, extra);
      let was_empty = s.queue.is_empty();
      s.queue.push(WriteEntry { payload, err_gen, slot_idx });
      s.queued_bytes = s.queued_bytes.saturating_add(charged_bytes);
      was_empty
    }

    #[inline]
    fn try_push_in_shard(&self, shard_idx: usize, rec: (&[u8], u64, bool, u32), extra: &P, staged: &mut Option<Box<[u8]>>, ctx: &SendCtx<'_>) -> Result<bool, &'static str> {
      let len = rec.0.len();
      let was_empty = {
        let mut s = lock(&self.q.shards[shard_idx].0);
        if self.q.closed.0.load(Ordering::Acquire) || ctx.is_closed() {
          return Err("worker disconnected");
        }
        if len > self.q.max_bytes || !self.q.reserve_in_shard(&mut s, len) {
          return Ok(false);
        }
        self.push_into_shard(&mut s, rec, extra, staged, len)
      };
      if was_empty {
        self.q.mark_shard_active(shard_idx);
      }
      Ok(true)
    }

    #[inline]
    fn send_encoded(&self, bytes: &[u8], ts: u64, is_stderr: bool, extra: &P, ctx: &SendCtx<'_>) -> Result<(), String> {
      let rec = (bytes, ts, is_stderr, ctx.last_error.epoch_relaxed());
      let len = bytes.len();
      let mut staged = (len > INLINE_ENCODE_THRESHOLD && (ctx.mode == BackpressureMode::Block || len <= self.q.max_bytes)).then(|| Box::<[u8]>::from(bytes));
      let shard_idx = thread_shard(self.q.shard_mask);
      match self.try_push_in_shard(shard_idx, rec, extra, &mut staged, ctx) {
        Ok(true) => Ok(()),
        Err(suffix) => ctx.fail(suffix),
        Ok(false) if ctx.mode == BackpressureMode::Lossy => {
          ctx.dropped.fetch_add(1, Ordering::Relaxed);
          ctx.fail("queue full; record dropped")
        }
        Ok(false) => self.send_block_slow(shard_idx, rec, extra, &mut staged, ctx),
      }
    }

    #[cold]
    fn send_block_slow(&self, shard_idx: usize, rec: (&[u8], u64, bool, u32), extra: &P, staged: &mut Option<Box<[u8]>>, ctx: &SendCtx<'_>) -> Result<(), String> {
      let len = rec.0.len();
      let oversized = len > self.q.max_bytes;
      self.q.block_waiters.0.fetch_add(1, Ordering::AcqRel);
      let res = loop {
        if self.q.closed.0.load(Ordering::Acquire) || ctx.is_closed() {
          break Err("worker disconnected");
        }
        if oversized {
          if self.q.try_claim_oversized_empty() {
            let was_empty = {
              let mut s = lock(&self.q.shards[shard_idx].0);
              if self.q.closed.0.load(Ordering::Acquire) || ctx.is_closed() {
                drop(s);
                self.q.release_batch(1, self.q.max_bytes);
                self.q.notify_block_waiters_if_any();
                break Err("worker disconnected");
              }
              self.push_into_shard(&mut s, rec, extra, staged, self.q.max_bytes)
            };
            if was_empty {
              self.q.mark_shard_active(shard_idx);
            }
            break Ok(());
          }
        } else {
          match self.try_push_in_shard(shard_idx, rec, extra, staged, ctx) {
            Ok(true) => break Ok(()),
            Err(suffix) => break Err(suffix),
            Ok(false) => {}
          }
        }
        // Wake worker to drain / reclaim idle credits before sleeping on not_full.
        self.q.urgent.0.store(true, Ordering::Release);
        self.q.wake_worker_if_sleeping();
        let g = lock(&self.q.block_mu.0);
        if self.q.closed.0.load(Ordering::Acquire) || ctx.is_closed() {
          break Err("worker disconnected");
        }
        let can_retry = if oversized {
          self.q.budget.0.avail_bytes.load(Ordering::Acquire) == self.q.max_bytes && self.q.budget.0.avail_records.load(Ordering::Acquire) == self.q.cap
        } else {
          self.q.budget.0.avail_records.load(Ordering::Acquire) >= 1 && self.q.budget.0.avail_bytes.load(Ordering::Acquire) >= len
        };
        if !can_retry {
          drop(self.q.not_full.wait(g).unwrap_or_else(|e| e.into_inner()));
        }
      };
      self.q.block_waiters.0.fetch_sub(1, Ordering::AcqRel);
      res.or_else(|suffix| ctx.fail(suffix))
    }

    fn flush_blocking(&self) {
      let (ack_tx, ack_rx) = std_mpsc::sync_channel(1);
      let (pushed, wake) = {
        let mut w = lock(&self.q.wake_state.0);
        if w.closed {
          (false, false)
        } else {
          w.flush_waiters.push(ack_tx);
          self.q.urgent.0.store(true, Ordering::Release);
          (true, std::mem::take(&mut w.worker_waiting))
        }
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

    fn shutdown_blocking(&self) {
      self.q.closed.0.store(true, Ordering::Release);
      let wake_worker = {
        let mut w = lock(&self.q.wake_state.0);
        if !w.closed {
          w.closed = true;
          self.q.urgent.0.store(true, Ordering::Release);
          std::mem::take(&mut w.worker_waiting)
        } else {
          false
        }
      };
      if wake_worker {
        self.q.not_empty.notify_one();
      }
      self.q.wake_block_waiters();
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
    closed: Option<&'a AtomicBool>,
  }
  impl SendCtx<'_> {
    #[inline]
    fn is_closed(&self) -> bool {
      self.closed.is_some_and(|c| c.load(Ordering::Acquire))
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

  fn enqueue_record<'a, P: SlotItem>(
    init: impl FnOnce() -> &'a Result<WorkerHandle<P>, String>, msg: &Arc<Message>, opts: FormatOptions, is_stderr: bool, extra: &P, ctx: SendCtx<'_>,
  ) -> Result<(), String> {
    let w = match init() {
      Ok(w) => w,
      Err(err) => {
        ctx.last_error.set_err(err.clone());
        return Err(err.clone());
      }
    };
    if ctx.mode == BackpressureMode::Lossy && (w.q.budget.0.avail_records.load(Ordering::Relaxed) == 0 || w.q.budget.0.avail_bytes.load(Ordering::Relaxed) == 0) {
      let shard_idx = thread_shard(w.q.shard_mask);
      let s = lock(&w.q.shards[shard_idx].0);
      if w.q.closed.0.load(Ordering::Acquire) || ctx.is_closed() {
        return ctx.fail("worker disconnected");
      }
      let no_rec = s.credit_records == 0 && w.q.budget.0.avail_records.load(Ordering::Acquire) == 0;
      let no_bytes = s.credit_bytes == 0 && w.q.budget.0.avail_bytes.load(Ordering::Acquire) == 0;
      if no_rec || no_bytes {
        ctx.dropped.fetch_add(1, Ordering::Relaxed);
        return ctx.fail("queue full; record dropped");
      }
    }
    let mut encoded = false;
    with_encoded_record(opts, msg, |bytes| {
      encoded = true;
      w.send_encoded(bytes, msg.ts, is_stderr, extra, &ctx)
    })
    .inspect_err(|err| {
      if !encoded {
        ctx.last_error.set_err(err.clone());
      }
    })
  }

  #[derive(Default)]
  struct PendingSlots {
    last: usize,
    slots: HashMap<usize, Arc<ErrorSlot>>,
  }
  impl PendingSlots {
    #[inline]
    fn record(&mut self, slot: &Arc<ErrorSlot>) {
      let ptr = Arc::as_ptr(slot) as usize;
      if self.last == ptr {
        return;
      }
      self.last = ptr;
      self.slots.entry(ptr).or_insert_with(|| Arc::clone(slot));
    }
    #[inline]
    fn is_empty(&self) -> bool {
      self.slots.is_empty()
    }
    fn finish_flush(&mut self, err: Option<String>) {
      self.last = 0;
      if let Some(msg) = err {
        for (_, slot) in self.slots.drain() {
          slot.set_err(msg.clone());
        }
      } else {
        self.slots.clear();
      }
    }
  }

  struct ConsoleSink {
    out: BufWriter<io::Stdout>,
    err: BufWriter<io::Stderr>,
    out_slots: PendingSlots,
    err_slots: PendingSlots,
  }
  impl ConsoleSink {
    fn stdio() -> Self {
      Self { out: BufWriter::with_capacity(64 * 1024, io::stdout()), err: BufWriter::with_capacity(64 * 1024, io::stderr()), out_slots: PendingSlots::default(), err_slots: PendingSlots::default() }
    }
    fn write_raw(&mut self, buf: &[u8], stderr: bool, slot: &Arc<ErrorSlot>) -> Result<(), String> {
      let (res, pending) = if stderr { (self.err.write_all(buf), &mut self.err_slots) } else { (self.out.write_all(buf), &mut self.out_slots) };
      res.map_err(|e| e.to_string())?;
      pending.record(slot);
      Ok(())
    }
    fn flush_stream<W: Write>(writer: &mut BufWriter<W>, slots: &mut PendingSlots) {
      if !slots.is_empty() {
        let err = writer.flush().err().map(|e| e.to_string());
        slots.finish_flush(err);
      }
    }
    fn flush_dirty(&mut self) {
      Self::flush_stream(&mut self.out, &mut self.out_slots);
      Self::flush_stream(&mut self.err, &mut self.err_slots);
    }
  }

  fn drain_coalesced_batch<S, P>(entries: &mut Vec<WriteEntry>, encoded_bytes: &[u8], slots: &[P], state: &mut S, mut on_write: impl FnMut(&mut S, RecordPayload, &[u8], u32, u16, &[P])) -> u32 {
    let mut total = 0u32;
    let mut drain = entries.drain(..);
    while let Some(entry) = drain.next() {
      let mut merged = 1u32;
      let mut err_gen = entry.err_gen;
      let slot_idx = entry.slot_idx;
      let payload = match entry.payload {
        RecordPayload::Encoded { start, mut end, ts, is_stderr } => {
          while let Some(WriteEntry { payload: RecordPayload::Encoded { start: ns, end: ne, is_stderr: nerr, .. }, err_gen: ng, slot_idx: nslot }) = drain.as_slice().first() {
            if *ns == end && *nerr == is_stderr && *nslot == slot_idx {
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
        other => other,
      };
      on_write(state, payload, encoded_bytes, err_gen, slot_idx, slots);
      total = total.wrapping_add(merged);
    }
    total
  }

  static STDIO_WORKER: OnceLock<Result<WorkerHandle<Arc<ErrorSlot>>, String>> = OnceLock::new();
  fn stdio_worker() -> &'static Result<WorkerHandle<Arc<ErrorSlot>>, String> {
    STDIO_WORKER.get_or_init(|| {
      WorkerHandle::spawn_sink(
        "cordis-console-0",
        DEFAULT_QUEUE_CAPACITY,
        DEFAULT_QUEUE_MAX_BYTES,
        ConsoleSink::stdio(),
        |sink, entries, encoded_bytes, slots| {
          drain_coalesced_batch(entries, encoded_bytes, slots, sink, |sink, payload, encoded_bytes, err_gen, slot_idx, slots| {
            let (_ts, is_stderr, buf) = payload.parts(encoded_bytes);
            if let Some(slot) = slots.get(slot_idx as usize) {
              match sink.write_raw(buf, is_stderr, slot) {
                Ok(()) => slot.clear_if_epoch(err_gen),
                Err(e) => slot.set_err(e),
              }
            }
          })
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
    pub(crate) fn write_record_batched<B, F>(&self, msg: &Arc<Message>, opts: FormatOptions, is_stderr: bool, last_error: &Arc<ErrorSlot>, mut on_batch: B, mut on_flush: F) -> Result<(), String>
    where
      B: FnMut(&mut S, &mut bool, &mut Vec<WriteEntry>, &[u8], &ErrorSlot) -> u32 + Send + 'static,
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
              (state, false),
              move |(state, dirty), entries, encoded_bytes, _slots| on_batch(state, dirty, entries, encoded_bytes, &w_slot),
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
        &(),
        SendCtx { mode: self.backpressure, dropped: &self.dropped, last_error, label: self.label, closed: None },
      )
    }
    pub(crate) fn write_record<W, F>(&self, msg: &Arc<Message>, opts: FormatOptions, is_stderr: bool, last_error: &Arc<ErrorSlot>, mut on_write: W, on_flush: F) -> Result<(), String>
    where
      W: FnMut(&mut S, &mut bool, u64, bool, &[u8]) -> Result<(), String> + Send + 'static,
      F: FnMut(&mut S) -> io::Result<()> + Send + 'static,
    {
      self.write_record_batched(
        msg,
        opts,
        is_stderr,
        last_error,
        move |state, dirty, entries, encoded_bytes, w_slot| {
          drain_coalesced_batch(entries, encoded_bytes, &[] as &[()], state, |state, payload, encoded_bytes, err_gen, _slot_idx, _slots| {
            let (ts, is_stderr, buf) = payload.parts(encoded_bytes);
            match on_write(state, dirty, ts, is_stderr, buf) {
              Ok(()) => w_slot.clear_if_epoch(err_gen),
              Err(e) => w_slot.set_err(e),
            }
          })
        },
        on_flush,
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

  enum ConsoleWorker {
    Shared { wrote: AtomicBool, closed: AtomicBool, dropped: AtomicU64 },
    Dedicated(Box<LazyWorker<ConsoleSink>>),
  }
  pub(super) struct ConsoleBackend(ConsoleWorker);
  impl ConsoleBackend {
    pub(super) fn stdio(queue_capacity: usize, queue_max_bytes: usize, backpressure: BackpressureMode) -> Self {
      Self(if queue_capacity == DEFAULT_QUEUE_CAPACITY && queue_max_bytes == DEFAULT_QUEUE_MAX_BYTES {
        ConsoleWorker::Shared { wrote: AtomicBool::new(false), closed: AtomicBool::new(false), dropped: AtomicU64::new(0) }
      } else {
        ConsoleWorker::Dedicated(Box::new(LazyWorker::new("cordis-console", "console exporter", queue_capacity, queue_max_bytes, backpressure, ConsoleSink::stdio())))
      })
    }
    pub(super) fn write_record(&self, msg: &Arc<Message>, opts: FormatOptions, mode: BackpressureMode, stream: ConsoleStream, last_error: &Arc<ErrorSlot>) -> Result<(), String> {
      let is_stderr = route_to_stderr(msg.kind, stream);
      match &self.0 {
        ConsoleWorker::Shared { wrote, closed, dropped } => {
          if closed.load(Ordering::Acquire) {
            let err = "console exporter worker disconnected".to_owned();
            last_error.set_err(err.clone());
            return Err(err);
          }
          if !wrote.load(Ordering::Relaxed) {
            wrote.store(true, Ordering::SeqCst);
            if closed.load(Ordering::SeqCst) {
              let err = "console exporter worker disconnected".to_owned();
              last_error.set_err(err.clone());
              return Err(err);
            }
          }
          enqueue_record(stdio_worker, msg, opts, is_stderr, last_error, SendCtx { mode, dropped, last_error, label: "console exporter", closed: Some(closed) })
        }
        ConsoleWorker::Dedicated(worker) => worker.write_record(
          msg,
          opts,
          is_stderr,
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
      if wrote.load(Ordering::SeqCst)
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
        ConsoleWorker::Shared { wrote, closed, .. } => {
          closed.store(true, Ordering::SeqCst);
          Self::with_stdio_worker(wrote, |w| {
            w.q.wake_block_waiters();
            w.flush_blocking();
          });
        }
        ConsoleWorker::Dedicated(worker) => worker.shutdown(),
      }
    }
  }
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) use backend::{LazyWorker, RecordPayload, WriteEntry};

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
