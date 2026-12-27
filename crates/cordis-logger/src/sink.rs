use std::collections::HashMap;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::atomic::{AtomicBool, AtomicU8};
use std::sync::atomic::{AtomicU64, Ordering};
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
      format: OutputFormat::Pretty,
      timestamps: true,
      timestamp_format: TimestampFormat::Iso8601,
      ansi: false,
      stream: ConsoleStream::Split,
      queue_capacity: DEFAULT_QUEUE_CAPACITY,
      queue_max_bytes: DEFAULT_QUEUE_MAX_BYTES,
      backpressure: BackpressureMode::Lossy,
    }
  }
}

#[derive(Default)]
#[repr(align(128))]
pub(crate) struct CachePadded<T>(pub(crate) T);
macro_rules! impl_config_with {
  ($($m:ident($f:ident: $t:ty)),+ $(,)?) => { $(pub fn $m(mut self, $f: $t) -> Self { self.$f = $f; self })+ };
}
#[cfg(not(target_arch = "wasm32"))]
pub(crate) use impl_config_with;
impl ExporterConfig {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn with_default_level(mut self, level: u8) -> Self {
    self.levels.get_or_insert_default().insert("default".into(), level);
    self
  }
  pub fn set_level_filter(&mut self, filter: &LogLevelFilter) {
    let map: HashMap<String, u8> = filter.default_level().map(|d| ("default".into(), d)).into_iter().chain(filter.targets().map(|(t, l)| (t.to_owned(), l))).collect();
    self.levels = (!map.is_empty()).then_some(map);
  }
  impl_config_with!(with_format(format: OutputFormat), with_timestamps(timestamps: bool), with_timestamp_format(timestamp_format: TimestampFormat), with_ansi(ansi: bool));
  impl_config_with!(with_stream(stream: ConsoleStream), with_queue_capacity(queue_capacity: usize), with_queue_max_bytes(queue_max_bytes: usize), with_backpressure(backpressure: BackpressureMode));
  #[inline]
  pub fn effective_level(&self, name: &str, fallback: Option<u8>) -> u8 {
    self.levels.as_ref().filter(|m| !m.is_empty()).and_then(|m| lookup_prefix_with_default(m, name)).or(fallback).unwrap_or(LoggerLevel::Info.as_u8())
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
  fn decode(st: u64) -> Option<String> {
    (st as u8 as usize).checked_sub(1).and_then(|i| STATIC_ERRS.get(i)).map(|s| (*s).to_owned())
  }
  pub(crate) fn get(&self) -> Option<String> {
    let st = self.state.0.load(Ordering::Acquire);
    if ((st >> 32) & 1) == 0 {
      return None;
    }
    Self::decode(st).or_else(|| {
      let g = lock(&self.err);
      let st = self.state.0.load(Ordering::Acquire);
      (((st >> 32) & 1) != 0).then(|| Self::decode(st).or_else(|| g.clone())).flatten()
    })
  }
  #[cold]
  pub(crate) fn set_err(&self, err: String) {
    *lock(&self.err) = Some(err);
    self.bump_odd(0);
  }
  #[cold]
  fn clear_locked(&self, expected: Option<u32>) {
    let mut g = lock(&self.err);
    let cur = self.state.0.load(Ordering::Acquire);
    let ep = (cur >> 32) as u32;
    if expected.map_or((ep & 1) != 0, |e| ep == e) && self.state.0.compare_exchange(cur, u64::from(ep.wrapping_add(1)) << 32, Ordering::AcqRel, Ordering::Relaxed).is_ok() && (cur as u8) == 0 {
      *g = None;
    }
  }
  #[inline]
  #[cfg(not(target_arch = "wasm32"))]
  pub(crate) fn clear_if_epoch(&self, expected: u32) {
    if (expected & 1) != 0 && (self.state.0.load(Ordering::Relaxed) >> 32) as u32 == expected {
      self.clear_locked(Some(expected));
    }
  }
  #[cfg(target_arch = "wasm32")]
  fn set(&self, err: Option<String>) {
    if let Some(e) = err {
      self.set_err(e)
    } else if ((self.state.0.load(Ordering::Relaxed) >> 32) & 1) != 0 {
      self.clear_locked(None)
    }
  }
}

macro_rules! impl_sink_exporter {
  ($ty:ty, $inner:ident) => {
    impl $ty {
      pub fn last_error(&self) -> Option<String> {
        self.last_error.get()
      }
      pub fn dropped_count(&self) -> u64 {
        self.$inner.dropped_count()
      }
      pub fn shutdown(&self) {
        self.$inner.shutdown();
      }
    }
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
        self.$inner.flush();
      }
      fn dropped_count(&self) -> u64 {
        self.$inner.dropped_count()
      }
    }
    impl Drop for $ty {
      fn drop(&mut self) {
        self.$inner.shutdown();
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

  pub(super) struct ConsoleBackend(Mutex<EncodeScratch>);
  impl ConsoleBackend {
    pub(super) fn stdio(_: usize, _: usize, _: BackpressureMode, _: &Arc<ErrorSlot>) -> Self {
      Self(Mutex::new(EncodeScratch::new(256)))
    }
    pub(super) fn write_record(&self, msg: &Arc<Message>, opts: FormatOptions, _: BackpressureMode, stream: ConsoleStream, last_error: &Arc<ErrorSlot>) -> Result<(), String> {
      let res = (|| {
        let mut scratch = lock(&self.0);
        encode_record_into(opts, msg, &mut scratch)?;
        (if route_to_stderr(msg.kind, stream) { io::stderr().write_all(scratch.as_bytes()) } else { io::stdout().write_all(scratch.as_bytes()) }).map_err(|e| e.to_string())
      })();
      last_error.set(res.as_ref().err().cloned());
      res
    }
    pub(super) fn dropped_count(&self) -> u64 {
      0
    }
    pub(super) fn flush(&self) {
      let _ = (io::stdout().flush(), io::stderr().flush());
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
  use std::sync::atomic::AtomicUsize;
  use std::sync::{Condvar, LazyLock, OnceLock, mpsc as std_mpsc};
  use std::thread;
  use std::time::{Duration, Instant};

  use super::*;

  const INLINE_ENCODE_THRESHOLD: usize = 4 * 1024;
  const INLINE_ARENA_MAX_CAP: usize = 256 * 1024;
  const WORKER_FLUSH_INTERVAL: Duration = Duration::from_millis(50);
  const QUEUE_SHARDS: usize = 16;
  const ALL_SHARDS_MASK: u64 = (1u64 << QUEUE_SHARDS) - 1;
  const ITEMS_SHIFT: u32 = 40;
  const BYTES_MASK: u64 = (1u64 << ITEMS_SHIFT) - 1;
  const MAX_ITEMS: u64 = (1u64 << 24) - 1;
  const STATE_WROTE: u8 = 1;
  const STATE_CLOSED: u8 = 2;
  thread_local! {
    static PRODUCER_SHARD: Cell<usize> = const { Cell::new(usize::MAX) };
  }
  fn producer_shard_idx() -> usize {
    static NEXT_SHARD: AtomicUsize = AtomicUsize::new(0);
    PRODUCER_SHARD
      .try_with(|c| match c.get() {
        usize::MAX => {
          let next = NEXT_SHARD.fetch_add(1, Ordering::Relaxed) & (QUEUE_SHARDS - 1);
          c.set(next);
          next
        }
        idx => idx,
      })
      .unwrap_or(0)
  }
  enum Payload {
    Inline(usize, usize),
    Owned(Box<[u8]>),
  }
  struct QueuedRecord {
    payload: Payload,
    ts: u64,
    is_stderr: bool,
    err_gen: u32,
    slot: Option<Arc<ErrorSlot>>,
  }
  #[derive(Default)]
  struct ShardState {
    queue: Vec<QueuedRecord>,
    encoded_bytes: Vec<u8>,
    queued_bytes: u64,
    last_tag: usize,
  }
  #[derive(Default)]
  struct SharedQueue {
    cap: u64,
    max_bytes: u64,
    shard_arena_cap: usize,
    used: CachePadded<AtomicU64>,
    non_empty_mask: CachePadded<AtomicU64>,
    worker_sleeping: CachePadded<AtomicBool>,
    waiters_full: CachePadded<AtomicUsize>,
    closed: AtomicBool,
    urgent: AtomicBool,
    shards: [CachePadded<Mutex<ShardState>>; QUEUE_SHARDS],
    park: Mutex<Vec<std_mpsc::SyncSender<()>>>,
    not_empty: Condvar,
    not_full: Condvar,
  }
  impl SharedQueue {
    fn can_fit(&self, cur: u64, charged: u64, allow_oversized: bool) -> bool {
      if charged > self.max_bytes { allow_oversized && cur == 0 } else { (cur >> ITEMS_SHIFT) < self.cap && (cur & BYTES_MASK) + charged <= self.max_bytes }
    }
    fn release_budget(&self, items: u64, bytes: u64) {
      self.used.0.fetch_sub((items << ITEMS_SHIFT) | bytes, Ordering::SeqCst);
      if self.waiters_full.0.load(Ordering::SeqCst) > 0 {
        let _g = lock(&self.park);
        self.not_full.notify_all();
      }
    }
    fn poll_park_urgent(&self, p: &mut Vec<std_mpsc::SyncSender<()>>, flushes: &mut Vec<std_mpsc::SyncSender<()>>, closed: &mut bool) -> u64 {
      *closed = self.closed.load(Ordering::Acquire);
      flushes.append(p);
      if !*closed {
        self.urgent.store(false, Ordering::Relaxed);
      }
      let m = self.non_empty_mask.0.swap(0, Ordering::SeqCst);
      if *closed || !flushes.is_empty() { ALL_SHARDS_MASK } else { m }
    }
  }

  struct SendCtx<'a> {
    mode: BackpressureMode,
    dropped: &'a AtomicU64,
    last_error: &'a Arc<ErrorSlot>,
    err_base: u8,
    closed: Option<&'a AtomicU8>,
    tag_slot: bool,
  }
  impl SendCtx<'_> {
    fn is_closed(&self) -> bool {
      self.closed.is_some_and(|c| (c.load(Ordering::Acquire) & STATE_CLOSED) != 0)
    }
    #[cold]
    fn fail(&self, disconnected: bool) -> Result<(), String> {
      let idx = usize::from(self.err_base) + usize::from(disconnected);
      self.last_error.bump_odd((idx + 1) as u8);
      Err(STATIC_ERRS[idx].to_owned())
    }
  }
  pub(crate) trait SinkDriver: Send + 'static {
    fn coalesce_budget(&self, _ts: u64, _len: usize) -> (u64, u64) {
      (0, u64::MAX)
    }
    fn write(&mut self, ts: u64, is_stderr: bool, buf: &[u8], err_gen: u32, slot: Option<Arc<ErrorSlot>>);
    fn flush(&mut self, explicit: bool);
  }
  struct WorkerHandle {
    q: Arc<SharedQueue>,
    join: Mutex<Option<thread::JoinHandle<()>>>,
  }
  impl WorkerHandle {
    fn spawn<D: SinkDriver>(name: &str, cap: usize, max_bytes: usize, mut driver: D) -> Result<Self, String> {
      let (cap, max_bytes) = ((cap.max(1) as u64).min(MAX_ITEMS), (max_bytes.max(1) as u64).min(BYTES_MASK));
      let shard_arena_cap = (max_bytes as usize).min(INLINE_ARENA_MAX_CAP);
      let q = Arc::new(SharedQueue { cap, max_bytes, shard_arena_cap, ..SharedQueue::default() });
      let wq = Arc::clone(&q);
      let handle = thread::Builder::new()
        .name(name.to_owned())
        .spawn(move || {
          let (mut local, mut local_bytes, mut flushes) = (Vec::with_capacity((cap as usize).min(1024)), Vec::with_capacity(shard_arena_cap), Vec::new());
          let (mut dirty_since, mut writes_since_check) = (None::<Instant>, 0u32);
          loop {
            let mut closed = false;
            let mut mask = if wq.urgent.load(Ordering::Acquire) { wq.poll_park_urgent(&mut lock(&wq.park), &mut flushes, &mut closed) } else { wq.non_empty_mask.0.swap(0, Ordering::AcqRel) };
            if mask == 0 && !closed && flushes.is_empty() {
              let mut p = lock(&wq.park);
              loop {
                mask = wq.poll_park_urgent(&mut p, &mut flushes, &mut closed);
                if mask != 0 || closed || !flushes.is_empty() {
                  break;
                }
                wq.worker_sleeping.0.store(true, Ordering::SeqCst);
                mask = wq.non_empty_mask.0.swap(0, Ordering::SeqCst);
                if mask != 0 {
                  wq.worker_sleeping.0.store(false, Ordering::Relaxed);
                  break;
                }
                let timed_out = if let Some(since) = dirty_since {
                  let rem = WORKER_FLUSH_INTERVAL.saturating_sub(since.elapsed());
                  rem.is_zero() || {
                    let (np, res) = wq.not_empty.wait_timeout(p, rem).unwrap_or_else(|e| e.into_inner());
                    p = np;
                    res.timed_out() && !wq.closed.load(Ordering::Acquire) && p.is_empty() && wq.non_empty_mask.0.load(Ordering::SeqCst) == 0
                  }
                } else {
                  p = wq.not_empty.wait(p).unwrap_or_else(|e| e.into_inner());
                  false
                };
                wq.worker_sleeping.0.store(false, Ordering::Relaxed);
                if timed_out {
                  drop(p);
                  driver.flush(false);
                  (dirty_since, writes_since_check) = (None, 0);
                  break;
                }
              }
            }
            let mut batch_dirty = false;
            while mask != 0 {
              let idx = mask.trailing_zeros() as usize;
              mask &= mask - 1;
              let (batch_items, batch_bytes) = {
                let mut s = lock(&wq.shards[idx].0);
                if s.queue.is_empty() {
                  continue;
                }
                std::mem::swap(&mut s.queue, &mut local);
                if !s.encoded_bytes.is_empty() {
                  std::mem::swap(&mut s.encoded_bytes, &mut local_bytes);
                }
                (local.len() as u64, std::mem::take(&mut s.queued_bytes))
              };
              let mut drain = local.drain(..);
              while let Some(QueuedRecord { mut payload, ts, is_stderr, mut err_gen, slot }) = drain.next() {
                let mut merged = 1u32;
                if let Payload::Inline(start, ref mut end) = payload {
                  let (bms, mut head) = driver.coalesce_budget(ts, *end - start);
                  let (b0, b1) = ts.checked_div(bms).map_or((0, u64::MAX), |b| (b.saturating_mul(bms), b.saturating_add(1).saturating_mul(bms)));
                  while head > 0
                    && let Some(QueuedRecord { payload: Payload::Inline(ns, ne), ts: nts, is_stderr: nerr, err_gen: ng, slot: nslot }) = drain.as_slice().first()
                    && *ns == *end
                    && *nerr == is_stderr
                    && (nslot.is_none() || matches!((nslot, &slot), (Some(a), Some(b)) if Arc::ptr_eq(a, b)))
                    && (*ne - *ns) as u64 <= head
                    && (bms == 0 || (*nts >= b0 && *nts < b1))
                  {
                    (*end, head, err_gen, merged) = (*ne, head - (*ne - *ns) as u64, *ng, merged.wrapping_add(1));
                    let _ = drain.next();
                  }
                }
                let buf = match &payload {
                  Payload::Inline(s, e) => &local_bytes[*s..*e],
                  Payload::Owned(b) => b,
                };
                driver.write(ts, is_stderr, buf, err_gen, slot);
                (batch_dirty, writes_since_check) = (true, writes_since_check.wrapping_add(merged));
                if writes_since_check >= 256 {
                  writes_since_check = 0;
                  let now = Instant::now();
                  if now.saturating_duration_since(*dirty_since.get_or_insert(now)) >= WORKER_FLUSH_INTERVAL {
                    driver.flush(false);
                    (dirty_since, batch_dirty) = (None, false);
                  }
                }
              }
              drop(drain);
              local_bytes.clear();
              wq.release_budget(batch_items, batch_bytes);
            }
            if !flushes.is_empty() {
              driver.flush(true);
              (dirty_since, writes_since_check, batch_dirty) = (None, 0, false);
              flushes.drain(..).for_each(|ack| _ = ack.send(()));
            }
            if closed {
              break;
            }
            if batch_dirty && dirty_since.is_none() {
              dirty_since = Some(Instant::now());
            }
            (0..256).take_while(|_| !wq.urgent.load(Ordering::Acquire)).for_each(|_| std::hint::spin_loop());
          }
          driver.flush(true);
          let mut p = lock(&wq.park);
          wq.closed.store(true, Ordering::SeqCst);
          p.drain(..).for_each(|ack| _ = ack.send(()));
          wq.not_full.notify_all();
        })
        .map_err(|e| format!("failed to spawn {name} worker: {e}"))?;
      Ok(Self { q, join: Mutex::new(Some(handle)) })
    }
    fn enqueue(&self, msg: &Arc<Message>, opts: FormatOptions, is_stderr: bool, ctx: &SendCtx<'_>) -> Result<(), String> {
      let is_closed = || self.q.closed.load(Ordering::Acquire) || ctx.is_closed();
      if is_closed() {
        return ctx.fail(true);
      }
      if ctx.mode == BackpressureMode::Lossy {
        let cur = self.q.used.0.load(Ordering::Relaxed);
        if (cur >> ITEMS_SHIFT) >= self.q.cap || (cur & BYTES_MASK) >= self.q.max_bytes {
          ctx.dropped.fetch_add(1, Ordering::Relaxed);
          return ctx.fail(false);
        }
      }
      let mut encoded = false;
      with_encoded_record(opts, msg, |bytes| {
        encoded = true;
        let (err_gen, len, ts) = ((ctx.last_error.state.0.load(Ordering::Relaxed) >> 32) as u32, bytes.len(), msg.ts);
        let (charged, allow_oversized) = ((len as u64).min(BYTES_MASK), ctx.mode == BackpressureMode::Block);
        while self.q.used.0.try_update(Ordering::AcqRel, Ordering::Relaxed, |cur| self.q.can_fit(cur, charged, allow_oversized).then_some(cur + ((1u64 << ITEMS_SHIFT) | charged))).is_err() {
          if is_closed() {
            return ctx.fail(true);
          }
          if ctx.mode == BackpressureMode::Lossy {
            ctx.dropped.fetch_add(1, Ordering::Relaxed);
            return ctx.fail(false);
          }
          let mut p = lock(&self.q.park);
          self.q.waiters_full.0.fetch_add(1, Ordering::SeqCst);
          while !self.q.closed.load(Ordering::SeqCst) && !ctx.is_closed() && !self.q.can_fit(self.q.used.0.load(Ordering::SeqCst), charged, true) {
            self.q.urgent.store(true, Ordering::Release);
            self.q.not_empty.notify_one();
            p = self.q.not_full.wait(p).unwrap_or_else(|e| e.into_inner());
          }
          self.q.waiters_full.0.fetch_sub(1, Ordering::SeqCst);
          if is_closed() {
            return ctx.fail(true);
          }
        }
        let shard_idx = producer_shard_idx();
        let wake = {
          let mut s = lock(&self.q.shards[shard_idx].0);
          if is_closed() {
            drop(s);
            self.q.release_budget(1, charged);
            return ctx.fail(true);
          }
          let s = &mut *s;
          let was_empty = s.queue.is_empty();
          if s.encoded_bytes.capacity() == 0 && len <= INLINE_ENCODE_THRESHOLD {
            s.encoded_bytes.reserve(self.q.shard_arena_cap);
          }
          let payload = if len <= INLINE_ENCODE_THRESHOLD && len <= s.encoded_bytes.capacity().saturating_sub(s.encoded_bytes.len()) {
            let start = s.encoded_bytes.len();
            s.encoded_bytes.extend_from_slice(bytes);
            Payload::Inline(start, s.encoded_bytes.len())
          } else {
            Payload::Owned(Box::from(bytes))
          };
          let tag = Arc::as_ptr(ctx.last_error) as usize;
          let slot = (ctx.tag_slot && (was_empty || s.last_tag != tag)).then(|| {
            s.last_tag = tag;
            Arc::clone(ctx.last_error)
          });
          s.queue.push(QueuedRecord { payload, ts, is_stderr, err_gen, slot });
          s.queued_bytes = s.queued_bytes.saturating_add(charged);
          if was_empty {
            self.q.non_empty_mask.0.fetch_or(1u64 << shard_idx, Ordering::SeqCst);
          }
          was_empty && self.q.worker_sleeping.0.load(Ordering::SeqCst)
        };
        if wake {
          let _g = lock(&self.q.park);
          self.q.not_empty.notify_one();
        }
        Ok(())
      })
      .inspect_err(|err| {
        if !encoded {
          ctx.last_error.set_err(err.clone());
        }
      })
    }
    fn flush_blocking(&self) {
      let (tx, rx) = std_mpsc::sync_channel(1);
      let pushed = {
        let mut p = lock(&self.q.park);
        !self.q.closed.load(Ordering::Acquire) && {
          p.push(tx);
          self.q.urgent.store(true, Ordering::SeqCst);
          self.q.not_empty.notify_one();
          true
        }
      };
      if pushed {
        let _ = rx.recv();
      } else {
        drop(lock(&self.join));
      }
    }
    fn shutdown_blocking(&self) {
      {
        let _p = lock(&self.q.park);
        if !self.q.closed.swap(true, Ordering::SeqCst) {
          self.q.urgent.store(true, Ordering::SeqCst);
          self.q.not_empty.notify_one();
          self.q.not_full.notify_all();
        }
      }
      if let Some(h) = lock(&self.join).take() {
        let _ = h.join();
      }
    }
  }

  fn enqueue_res(res: &Result<WorkerHandle, String>, msg: &Arc<Message>, opts: FormatOptions, is_stderr: bool, ctx: &SendCtx<'_>) -> Result<(), String> {
    res
      .as_ref()
      .map_err(|err| {
        ctx.last_error.set_err(err.clone());
        err.clone()
      })?
      .enqueue(msg, opts, is_stderr, ctx)
  }
  pub(super) struct ConsoleSink {
    io: (BufWriter<io::Stdout>, BufWriter<io::Stderr>),
    cur_slot: Option<Arc<ErrorSlot>>,
    pending: [Vec<Arc<ErrorSlot>>; 2],
    dedicated: bool,
  }
  impl ConsoleSink {
    fn new(slot: Option<Arc<ErrorSlot>>) -> Self {
      Self { io: (BufWriter::with_capacity(64 * 1024, io::stdout()), BufWriter::with_capacity(64 * 1024, io::stderr())), dedicated: slot.is_some(), cur_slot: slot, pending: [Vec::new(), Vec::new()] }
    }
  }
  impl SinkDriver for ConsoleSink {
    fn write(&mut self, _: u64, stderr: bool, buf: &[u8], err_gen: u32, slot: Option<Arc<ErrorSlot>>) {
      let res = if stderr { self.io.1.write_all(buf) } else { self.io.0.write_all(buf) };
      if slot.is_some() {
        self.cur_slot = slot;
      }
      let Some(slot) = self.cur_slot.as_ref() else { return };
      match res {
        Ok(()) => {
          slot.clear_if_epoch(err_gen);
          let p = &mut self.pending[usize::from(stderr)];
          if !p.iter().any(|s| Arc::ptr_eq(s, slot)) {
            p.push(Arc::clone(slot));
          }
        }
        Err(e) => slot.set_err(e.to_string()),
      }
    }
    fn flush(&mut self, explicit: bool) {
      let [p0, p1] = &mut self.pending;
      for (w, p) in [(&mut self.io.0 as &mut dyn Write, p0), (&mut self.io.1 as &mut dyn Write, p1)] {
        if p.is_empty() && !(explicit && self.dedicated) {
          continue;
        }
        if let Err(e) = w.flush() {
          let msg = e.to_string();
          if p.is_empty()
            && let Some(s) = self.cur_slot.as_ref()
          {
            s.set_err(msg.clone());
          }
          p.drain(..).for_each(|s| s.set_err(msg.clone()));
        } else {
          p.clear();
        }
      }
      if explicit && !self.dedicated {
        self.cur_slot = None;
      }
    }
  }

  static STDIO_WORKER_STARTED: AtomicBool = AtomicBool::new(false);
  static STDIO_WORKER: LazyLock<Result<WorkerHandle, String>> = LazyLock::new(|| {
    STDIO_WORKER_STARTED.store(true, Ordering::Release);
    WorkerHandle::spawn("cordis-console-0", DEFAULT_QUEUE_CAPACITY, DEFAULT_QUEUE_MAX_BYTES, ConsoleSink::new(None))
  });
  pub(crate) struct LazyWorker<D> {
    err_base: u8,
    backpressure: BackpressureMode,
    dropped: AtomicU64,
    closed: AtomicBool,
    init: Mutex<Option<(&'static str, usize, usize, D)>>,
    worker: OnceLock<Result<WorkerHandle, String>>,
  }
  impl<D: SinkDriver> LazyWorker<D> {
    pub(crate) fn new(name: &'static str, err_base: u8, cap: usize, max_bytes: usize, backpressure: BackpressureMode, driver: D) -> Self {
      Self { err_base, backpressure, dropped: AtomicU64::new(0), closed: AtomicBool::new(false), init: Mutex::new(Some((name, cap, max_bytes, driver))), worker: OnceLock::new() }
    }
    pub(crate) fn write_record(&self, msg: &Arc<Message>, opts: FormatOptions, is_stderr: bool, last_error: &Arc<ErrorSlot>) -> Result<(), String> {
      let ctx = SendCtx { mode: self.backpressure, dropped: &self.dropped, last_error, err_base: self.err_base, closed: None, tag_slot: false };
      if self.closed.load(Ordering::Acquire) {
        return ctx.fail(true);
      }
      let res = self.worker.get_or_init(|| {
        let (name, cap, max_bytes, driver) = (!self.closed.load(Ordering::Acquire)).then(|| lock(&self.init).take()).flatten().ok_or_else(|| STATIC_ERRS[usize::from(self.err_base) + 1].to_owned())?;
        WorkerHandle::spawn(name, cap, max_bytes, driver)
      });
      enqueue_res(res, msg, opts, is_stderr, &ctx)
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
      if let Ok(w) = self.worker.get_or_init(|| Err(STATIC_ERRS[usize::from(self.err_base) + 1].to_owned())) {
        w.shutdown_blocking();
      }
    }
  }
  pub(super) enum ConsoleBackend {
    Shared { state: AtomicU8, dropped: CachePadded<AtomicU64> },
    Dedicated(Box<LazyWorker<ConsoleSink>>),
  }
  impl ConsoleBackend {
    pub(super) fn stdio(cap: usize, max_bytes: usize, bp: BackpressureMode, last_error: &Arc<ErrorSlot>) -> Self {
      if cap == DEFAULT_QUEUE_CAPACITY && max_bytes == DEFAULT_QUEUE_MAX_BYTES {
        Self::Shared { state: AtomicU8::new(0), dropped: CachePadded::default() }
      } else {
        Self::Dedicated(Box::new(LazyWorker::new("cordis-console", 0, cap, max_bytes, bp, ConsoleSink::new(Some(Arc::clone(last_error))))))
      }
    }
    pub(super) fn write_record(&self, msg: &Arc<Message>, opts: FormatOptions, mode: BackpressureMode, stream: ConsoleStream, last_error: &Arc<ErrorSlot>) -> Result<(), String> {
      let is_stderr = route_to_stderr(msg.kind, stream);
      match self {
        Self::Shared { state, dropped } => {
          let ctx = SendCtx { mode, dropped: &dropped.0, last_error, err_base: 0, closed: Some(state), tag_slot: true };
          let st = state.load(Ordering::Acquire);
          if (st & STATE_CLOSED) != 0 || (st != STATE_WROTE && (state.fetch_or(STATE_WROTE, Ordering::AcqRel) & STATE_CLOSED) != 0) {
            return ctx.fail(true);
          }
          enqueue_res(&STDIO_WORKER, msg, opts, is_stderr, &ctx)
        }
        Self::Dedicated(w) => w.write_record(msg, opts, is_stderr, last_error),
      }
    }
    pub(super) fn dropped_count(&self) -> u64 {
      match self {
        Self::Shared { dropped, .. } => dropped.0.load(Ordering::Relaxed),
        Self::Dedicated(w) => w.dropped_count(),
      }
    }
    fn sync(&self, close: bool) {
      match self {
        Self::Shared { state, .. } => {
          let wrote = ((if close { state.fetch_or(STATE_CLOSED, Ordering::SeqCst) } else { state.load(Ordering::Acquire) }) & STATE_WROTE) != 0;
          if (close || wrote)
            && let Some(w) = STDIO_WORKER_STARTED.load(Ordering::Acquire).then(|| STDIO_WORKER.as_ref().ok()).flatten()
          {
            if close {
              let _g = lock(&w.q.park);
              w.q.not_full.notify_all();
            }
            if wrote {
              w.flush_blocking();
            }
          }
        }
        Self::Dedicated(w) if close => w.shutdown(),
        Self::Dedicated(w) => w.flush(),
      }
    }
    pub(super) fn flush(&self) {
      self.sync(false);
    }
    pub(super) fn shutdown(&self) {
      self.sync(true);
    }
  }
}
#[cfg(not(target_arch = "wasm32"))]
pub(crate) use backend::{LazyWorker, SinkDriver};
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
    config.queue_capacity = if config.queue_capacity == 0 { DEFAULT_QUEUE_CAPACITY } else { config.queue_capacity };
    config.queue_max_bytes = if config.queue_max_bytes == 0 { DEFAULT_QUEUE_MAX_BYTES } else { config.queue_max_bytes };
    let last_error = Arc::default();
    let backend = backend::ConsoleBackend::stdio(config.queue_capacity, config.queue_max_bytes, config.backpressure, &last_error);
    Self { config, backend, last_error }
  }
  fn write_record(&self, msg: &Arc<Message>, opts: FormatOptions) -> Result<(), String> {
    self.backend.write_record(msg, opts, self.config.backpressure, self.config.stream, &self.last_error)
  }
}
impl_sink_exporter!(ConsoleExporter, backend);
