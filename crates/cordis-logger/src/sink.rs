use std::collections::HashMap;
use std::fmt;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::atomic::{AtomicBool, AtomicU8};
use std::sync::{
  Arc, Mutex,
  atomic::{AtomicU64, Ordering},
};

#[cfg(target_arch = "wasm32")]
use crate::format::{EncodeScratch, encode_record_into};
use crate::format::{FormatOptions, OutputFormat, TimestampFormat};
#[cfg(not(target_arch = "wasm32"))]
use crate::format::{format_ymd, with_encoded_record};
use crate::level::{LogLevelFilter, LoggerLevel, LoggerType, lookup_prefix_with_default};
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
    if let Some(p) = [("none", Self::None), ("daily", Self::Daily), ("hourly", Self::Hourly), ("minutely", Self::Minutely)].into_iter().find_map(|(k, v)| t.eq_ignore_ascii_case(k).then_some(v)) {
      return Ok(p);
    }
    let (pfx, s) = t.split_once(':').map(|(a, b)| (a, b.trim())).ok_or_else(err)?;
    let split = s.bytes().position(|b| !b.is_ascii_digit()).unwrap_or(s.len());
    let (n, u) = (s[..split].parse::<u64>().map_err(|_| err())?, s[split..].trim());
    let mult = if u.is_empty() || u.eq_ignore_ascii_case("b") { 1 } else { Self::UNITS.iter().find_map(|&(k, m)| u.eq_ignore_ascii_case(k).then_some(m)).ok_or_else(err)? };
    let b = n.checked_mul(mult).filter(|&b| b > 0).ok_or_else(err)?;
    [("size", Self::Size(b)), ("daily-or-size", Self::DailyOrSize(b)), ("hourly-or-size", Self::HourlyOrSize(b)), ("minutely-or-size", Self::MinutelyOrSize(b))]
      .into_iter()
      .find_map(|(k, v)| pfx.eq_ignore_ascii_case(k).then_some(v))
      .ok_or_else(err)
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
  pub fn with_format(mut self, format: OutputFormat) -> Self {
    self.format = format;
    self
  }
  pub fn with_timestamps(mut self, timestamps: bool) -> Self {
    self.timestamps = timestamps;
    self
  }
  pub fn with_timestamp_format(mut self, timestamp_format: TimestampFormat) -> Self {
    self.timestamp_format = timestamp_format;
    self
  }
  pub fn with_ansi(mut self, ansi: bool) -> Self {
    self.ansi = ansi;
    self
  }
  pub fn with_stream(mut self, stream: ConsoleStream) -> Self {
    self.stream = stream;
    self
  }
  pub fn with_queue_capacity(mut self, queue_capacity: usize) -> Self {
    self.queue_capacity = queue_capacity;
    self
  }
  pub fn with_queue_max_bytes(mut self, queue_max_bytes: usize) -> Self {
    self.queue_max_bytes = queue_max_bytes;
    self
  }
  pub fn with_backpressure(mut self, backpressure: BackpressureMode) -> Self {
    self.backpressure = backpressure;
    self
  }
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
  #[cfg(not(target_arch = "wasm32"))]
  fn clear_if_epoch(&self, expected: u32) {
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

#[cfg(target_arch = "wasm32")]
mod backend {
  use super::*;
  use std::io::{self, Write};
  pub(super) struct ConsoleBackend(Mutex<EncodeScratch>);
  impl ConsoleBackend {
    pub(super) fn stdio(_: usize, _: usize, _: &Arc<ErrorSlot>) -> Self {
      Self(Mutex::new(EncodeScratch::new(256)))
    }
    pub(super) fn send(&self, msg: &Arc<Message>, opts: FormatOptions, _: BackpressureMode, is_stderr: bool, last_error: &Arc<ErrorSlot>) -> Result<(), String> {
      let mut s = lock(&self.0);
      let res = encode_record_into(opts, msg, &mut s).and_then(|()| (if is_stderr { io::stderr().write_all(s.as_bytes()) } else { io::stdout().write_all(s.as_bytes()) }).map_err(|e| e.to_string()));
      last_error.set(res.as_ref().err().cloned());
      res
    }
    pub(super) fn dropped_count(&self) -> u64 {
      0
    }
    pub(super) fn sync(&self, _: bool) {
      let _ = (io::stdout().flush(), io::stderr().flush());
    }
  }
}
#[cfg(not(target_arch = "wasm32"))]
mod backend {
  use std::cell::Cell;
  use std::collections::VecDeque;
  use std::ffi::{OsStr, OsString};
  use std::fs::File;
  use std::io::{self, BufWriter, Write};
  use std::path::{Path, PathBuf};
  use std::sync::{Condvar, LazyLock, OnceLock, atomic::AtomicUsize, mpsc as std_mpsc};
  use std::thread;
  use std::time::{Duration, Instant};

  use super::*;
  use cordis_fs::local::safe_open::{CapDir, create_dir_all_nofollow_temp as create_dir_all_nofollow, has_trailing_separator, open_regular_file_in_dir};
  use cordis_integrity::ascii::DEC_DIGITS_LUT;
  const INLINE_ENCODE_THRESHOLD: usize = 4 * 1024;
  const FILE_WRITE_BUF_CAP: usize = 128 * 1024;
  const WORKER_FLUSH_INTERVAL: Duration = Duration::from_millis(50);
  const QUEUE_SHARDS: usize = 16;
  const ITEMS_SHIFT: u32 = 40;
  const BYTES_MASK: u64 = (1u64 << ITEMS_SHIFT) - 1;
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
  struct QueuedRecord(Payload, u64, bool, u32, Option<Arc<ErrorSlot>>);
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
  }
  struct SendCtx<'a>(BackpressureMode, &'a AtomicU64, &'a Arc<ErrorSlot>, u8, Option<&'a AtomicU8>, bool);
  impl SendCtx<'_> {
    fn is_closed(&self, q: &SharedQueue) -> bool {
      q.closed.load(Ordering::Acquire) || self.4.is_some_and(|c| (c.load(Ordering::Acquire) & STATE_CLOSED) != 0)
    }
    #[cold]
    fn fail(&self, disc: bool) -> Result<(), String> {
      let idx = usize::from(self.3) + usize::from(disc);
      self.2.bump_odd((idx + 1) as u8);
      Err(STATIC_ERRS[idx].to_owned())
    }
    #[cold]
    fn drop_lossy(&self) -> Result<(), String> {
      self.1.fetch_add(1, Ordering::Relaxed);
      self.fail(false)
    }
  }
  enum Sink {
    Console { io: (BufWriter<io::Stdout>, BufWriter<io::Stderr>), cur_slot: Option<Arc<ErrorSlot>>, pending: [Vec<Arc<ErrorSlot>>; 2], dedicated: bool },
    File(Box<FileState>),
  }
  impl Sink {
    fn console(cur_slot: Option<Arc<ErrorSlot>>, dedicated: bool) -> Self {
      Self::Console { io: (BufWriter::with_capacity(64 * 1024, io::stdout()), BufWriter::with_capacity(64 * 1024, io::stderr())), cur_slot, pending: [Vec::new(), Vec::new()], dedicated }
    }
    fn coalesce_budget(&self, ts: u64, len: usize) -> (u64, u64, u64) {
      let Self::File(fs) = self else { return (0, u64::MAX, u64::MAX) };
      let (_, b0, b1, crossed) = fs.bucket_for(ts);
      let max_b = fs.policy.1;
      let head = if max_b == u64::MAX {
        u64::MAX
      } else {
        let (cur, first) = (fs.size, len as u64);
        max_b.saturating_sub(if crossed || (cur > 0 && cur.saturating_add(first) > max_b) { first } else { cur.saturating_add(first) })
      };
      (b0, b1, head)
    }
    fn write(&mut self, ts: u64, stderr: bool, buf: &[u8], err_gen: u32, slot: Option<Arc<ErrorSlot>>) {
      match self {
        Self::Console { io, cur_slot, pending, .. } => {
          let res = if stderr { io.1.write_all(buf) } else { io.0.write_all(buf) };
          slot.into_iter().for_each(|s| *cur_slot = Some(s));
          let Some(s) = cur_slot.as_ref() else { return };
          if let Err(e) = res {
            return s.set_err(e.to_string());
          }
          s.clear_if_epoch(err_gen);
          let p = &mut pending[usize::from(stderr)];
          if !p.iter().any(|x| Arc::ptr_eq(x, s)) {
            p.push(Arc::clone(s));
          }
        }
        Self::File(fs) => match fs.write_batch(ts, buf) {
          Ok(()) => fs.last_error.clear_if_epoch(err_gen),
          Err(e) => fs.last_error.set_err(e.to_string()),
        },
      }
    }
    fn flush(&mut self, explicit: bool) {
      match self {
        Self::Console { io, cur_slot, pending: [p0, p1], dedicated } => {
          for (w, p) in [(&mut io.0 as &mut dyn Write, p0), (&mut io.1 as &mut dyn Write, p1)] {
            if (!p.is_empty() || (explicit && *dedicated))
              && let Err(e) = w.flush()
            {
              let msg = e.to_string();
              if p.is_empty()
                && let Some(s) = cur_slot.as_ref()
              {
                s.set_err(msg.clone());
              }
              p.drain(..).for_each(|s| s.set_err(msg.clone()));
            } else {
              p.clear();
            }
          }
          cur_slot.take_if(|_| explicit && !*dedicated);
        }
        Self::File(fs) => {
          let _ = fs.flush_buf().map_err(|e| fs.last_error.set_err(e.to_string()));
        }
      }
    }
  }
  struct WorkerHandle {
    q: Arc<SharedQueue>,
    join: Mutex<Option<thread::JoinHandle<()>>>,
  }
  impl WorkerHandle {
    fn spawn(name: &str, cap: usize, max_bytes: usize, mut sink: Sink) -> Result<Self, String> {
      let (cap, max_bytes) = ((cap.max(1) as u64).min((1u64 << 24) - 1), (max_bytes.max(1) as u64).min(BYTES_MASK));
      let shard_arena_cap = (max_bytes as usize).min(256 * 1024);
      let q = Arc::new(SharedQueue { cap, max_bytes, shard_arena_cap, ..SharedQueue::default() });
      let wq = Arc::clone(&q);
      let handle = thread::Builder::new()
        .name(name.to_owned())
        .spawn(move || {
          let (mut local, mut local_bytes, mut flushes) = (Vec::with_capacity((cap as usize).min(1024)), Vec::with_capacity(shard_arena_cap), Vec::new());
          let (mut dirty_since, mut writes_since_check) = (None::<Instant>, 0u32);
          loop {
            let mut closed = false;
            let mut mask = if wq.urgent.load(Ordering::Acquire) { 0 } else { wq.non_empty_mask.0.swap(0, Ordering::AcqRel) };
            if mask == 0 {
              let mut p = lock(&wq.park);
              loop {
                closed = wq.closed.load(Ordering::Acquire);
                flushes.append(&mut p);
                wq.urgent.store(closed, Ordering::Relaxed);
                if closed || !flushes.is_empty() {
                  mask = (1u64 << QUEUE_SHARDS) - 1;
                  break;
                }
                wq.worker_sleeping.0.store(true, Ordering::SeqCst);
                mask = wq.non_empty_mask.0.swap(0, Ordering::SeqCst);
                if mask != 0 {
                  wq.worker_sleeping.0.store(false, Ordering::Relaxed);
                  break;
                }
                let timed_out = if let Some(rem) = dirty_since.map(|s| WORKER_FLUSH_INTERVAL.saturating_sub(s.elapsed())) {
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
                  sink.flush(false);
                  (dirty_since, writes_since_check) = (None, 0);
                  break;
                }
              }
            }
            while mask != 0 {
              let idx = mask.trailing_zeros() as usize;
              mask &= mask - 1;
              let (batch_items, batch_bytes) = {
                let mut s = lock(&wq.shards[idx].0);
                if s.queue.is_empty() {
                  continue;
                }
                std::mem::swap(&mut s.queue, &mut local);
                std::mem::swap(&mut s.encoded_bytes, &mut local_bytes);
                (local.len() as u64, std::mem::take(&mut s.queued_bytes))
              };
              let mut drain = local.drain(..);
              while let Some(QueuedRecord(mut payload, ts, is_stderr, mut err_gen, slot)) = drain.next() {
                let mut merged = 1u32;
                if let Payload::Inline(start, ref mut end) = payload {
                  let (b0, b1, mut head) = sink.coalesce_budget(ts, *end - start);
                  while head > 0
                    && let Some(QueuedRecord(Payload::Inline(ns, ne), nts, nerr, ng, nslot)) = drain.as_slice().first()
                    && *ns == *end
                    && *nerr == is_stderr
                    && (nslot.is_none() || matches!((nslot, &slot), (Some(a), Some(b)) if Arc::ptr_eq(a, b)))
                    && (*ne - *ns) as u64 <= head
                    && *nts >= b0
                    && *nts <= b1
                  {
                    (*end, head, err_gen, merged) = (*ne, head - (*ne - *ns) as u64, *ng, merged.wrapping_add(1));
                    let _ = drain.next();
                  }
                }
                let buf = match &payload {
                  Payload::Inline(s, e) => &local_bytes[*s..*e],
                  Payload::Owned(b) => b,
                };
                sink.write(ts, is_stderr, buf, err_gen, slot);
                writes_since_check = writes_since_check.wrapping_add(merged);
                if writes_since_check >= 256 {
                  writes_since_check = 0;
                  let now = Instant::now();
                  if now.saturating_duration_since(*dirty_since.get_or_insert(now)) >= WORKER_FLUSH_INTERVAL {
                    sink.flush(false);
                    dirty_since = None;
                  }
                }
              }
              drop(drain);
              local_bytes.clear();
              wq.release_budget(batch_items, batch_bytes);
            }
            if !flushes.is_empty() {
              sink.flush(true);
              (dirty_since, writes_since_check) = (None, 0);
              flushes.drain(..).for_each(|ack| _ = ack.send(()));
            }
            if closed {
              break;
            }
            if writes_since_check > 0 {
              dirty_since.get_or_insert_with(Instant::now);
            }
            (0..256).take_while(|_| !wq.urgent.load(Ordering::Acquire)).for_each(|_| std::hint::spin_loop());
          }
          sink.flush(true);
          let mut p = lock(&wq.park);
          wq.closed.store(true, Ordering::SeqCst);
          p.drain(..).for_each(|ack| _ = ack.send(()));
          wq.not_full.notify_all();
        })
        .map_err(|e| format!("failed to spawn {name} worker: {e}"))?;
      Ok(Self { q, join: Mutex::new(Some(handle)) })
    }
    fn enqueue(&self, msg: &Arc<Message>, opts: FormatOptions, is_stderr: bool, ctx: &SendCtx<'_>) -> Result<(), String> {
      if ctx.is_closed(&self.q) {
        return ctx.fail(true);
      }
      if ctx.0 == BackpressureMode::Lossy {
        let cur = self.q.used.0.load(Ordering::Relaxed);
        if (cur >> ITEMS_SHIFT) >= self.q.cap || (cur & BYTES_MASK) >= self.q.max_bytes {
          return ctx.drop_lossy();
        }
      }
      with_encoded_record(opts, msg, |bytes| {
        let (err_gen, len, ts) = ((ctx.2.state.0.load(Ordering::Relaxed) >> 32) as u32, bytes.len(), msg.ts);
        let (charged, block) = ((len as u64).min(BYTES_MASK), ctx.0 == BackpressureMode::Block);
        while self.q.used.0.try_update(Ordering::AcqRel, Ordering::Relaxed, |cur| self.q.can_fit(cur, charged, block).then_some(cur + ((1u64 << ITEMS_SHIFT) | charged))).is_err() {
          if ctx.is_closed(&self.q) {
            return ctx.fail(true);
          }
          if !block {
            return ctx.drop_lossy();
          }
          let mut p = lock(&self.q.park);
          self.q.waiters_full.0.fetch_add(1, Ordering::SeqCst);
          while !ctx.is_closed(&self.q) && !self.q.can_fit(self.q.used.0.load(Ordering::SeqCst), charged, true) {
            self.q.urgent.store(true, Ordering::Release);
            self.q.not_empty.notify_one();
            p = self.q.not_full.wait(p).unwrap_or_else(|e| e.into_inner());
          }
          self.q.waiters_full.0.fetch_sub(1, Ordering::SeqCst);
        }
        let shard_idx = producer_shard_idx();
        let wake = {
          let mut s = lock(&self.q.shards[shard_idx].0);
          if ctx.is_closed(&self.q) {
            drop(s);
            self.q.release_budget(1, charged);
            return ctx.fail(true);
          }
          let (was_empty, s) = (s.queue.is_empty(), &mut *s);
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
          let tag = Arc::as_ptr(ctx.2) as usize;
          let slot = (ctx.5 && (was_empty || s.last_tag != tag)).then(|| {
            s.last_tag = tag;
            Arc::clone(ctx.2)
          });
          s.queue.push(QueuedRecord(payload, ts, is_stderr, err_gen, slot));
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
      .inspect_err(|err| ctx.2.set_err(err.clone()))?
    }
    fn sync(&self, close: bool) {
      let rx = {
        let mut p = lock(&self.q.park);
        if close {
          if !self.q.closed.swap(true, Ordering::SeqCst) {
            self.q.urgent.store(true, Ordering::SeqCst);
            self.q.not_empty.notify_one();
            self.q.not_full.notify_all();
          }
          None
        } else if !self.q.closed.load(Ordering::Acquire) {
          let (tx, rx) = std_mpsc::sync_channel(1);
          p.push(tx);
          self.q.urgent.store(true, Ordering::SeqCst);
          self.q.not_empty.notify_one();
          Some(rx)
        } else {
          None
        }
      };
      if let Some(rx) = rx {
        let _ = rx.recv();
      } else if close && let Some(h) = lock(&self.join).take() {
        let _ = h.join();
      }
    }
  }

  static STDIO_WORKER_STARTED: AtomicBool = AtomicBool::new(false);
  static STDIO_WORKER: LazyLock<Result<WorkerHandle, String>> = LazyLock::new(|| {
    STDIO_WORKER_STARTED.store(true, Ordering::Release);
    WorkerHandle::spawn("cordis-console-0", DEFAULT_QUEUE_CAPACITY, DEFAULT_QUEUE_MAX_BYTES, Sink::console(None, false))
  });
  pub(super) struct LazyState {
    err_base: u8,
    dropped: AtomicU64,
    init: Mutex<Option<(&'static str, usize, usize, Sink)>>,
    worker: OnceLock<Result<WorkerHandle, String>>,
  }
  pub(super) enum ConsoleBackend {
    Shared { state: AtomicU8, dropped: CachePadded<AtomicU64> },
    Lazy(Box<LazyState>),
  }
  impl ConsoleBackend {
    fn lazy(name: &'static str, err_base: u8, cap: usize, max_bytes: usize, sink: Sink) -> Self {
      Self::Lazy(Box::new(LazyState { err_base, dropped: AtomicU64::new(0), init: Mutex::new(Some((name, cap, max_bytes, sink))), worker: OnceLock::new() }))
    }
    pub(super) fn stdio(cap: usize, max_bytes: usize, last_error: &Arc<ErrorSlot>) -> Self {
      if cap == DEFAULT_QUEUE_CAPACITY && max_bytes == DEFAULT_QUEUE_MAX_BYTES {
        Self::Shared { state: AtomicU8::new(0), dropped: CachePadded::default() }
      } else {
        Self::lazy("cordis-console", 0, cap, max_bytes, Sink::console(Some(Arc::clone(last_error)), true))
      }
    }
    pub(super) fn send(&self, msg: &Arc<Message>, opts: FormatOptions, mode: BackpressureMode, is_stderr: bool, last_error: &Arc<ErrorSlot>) -> Result<(), String> {
      let (res, ctx) = match self {
        Self::Shared { state, dropped } => {
          let ctx = SendCtx(mode, &dropped.0, last_error, 0, Some(state), true);
          let st = state.load(Ordering::Acquire);
          if (st & STATE_CLOSED) != 0 || (st != STATE_WROTE && (state.fetch_or(STATE_WROTE, Ordering::AcqRel) & STATE_CLOSED) != 0) {
            return ctx.fail(true);
          }
          (&*STDIO_WORKER, ctx)
        }
        Self::Lazy(w) => {
          let ctx = SendCtx(mode, &w.dropped, last_error, w.err_base, None, false);
          let res = w.worker.get_or_init(|| {
            let (name, cap, max_bytes, sink) = lock(&w.init).take().ok_or_else(|| STATIC_ERRS[usize::from(w.err_base) + 1].to_owned())?;
            WorkerHandle::spawn(name, cap, max_bytes, sink)
          });
          (res, ctx)
        }
      };
      res
        .as_ref()
        .map_err(|err| {
          ctx.2.set_err(err.clone());
          err.clone()
        })?
        .enqueue(msg, opts, is_stderr, &ctx)
    }
    pub(super) fn dropped_count(&self) -> u64 {
      match self {
        Self::Shared { dropped, .. } => dropped.0.load(Ordering::Relaxed),
        Self::Lazy(w) => w.dropped.load(Ordering::Relaxed),
      }
    }
    pub(super) fn sync(&self, close: bool) {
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
              w.sync(false);
            }
          }
        }
        Self::Lazy(w) => {
          let handle = if close {
            lock(&w.init).take();
            w.worker.get_or_init(|| Err(STATIC_ERRS[usize::from(w.err_base) + 1].to_owned())).as_ref().ok()
          } else {
            w.worker.get().and_then(|r| r.as_ref().ok())
          };
          handle.into_iter().for_each(|h| h.sync(close));
        }
      }
    }
  }
  fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg)
  }
  type CachedArchive = ([u8; 16], u64, OsString);
  fn scan_archives(dir: &CapDir, base: &str, max_entries: usize) -> io::Result<(Vec<(CachedArchive, bool)>, bool)> {
    let (mut out, mut truncated) = (Vec::new(), false);
    for (idx, entry) in dir.entries()?.take(max_entries.saturating_add(1)).enumerate() {
      let entry = entry?;
      if idx >= max_entries {
        truncated = true;
        break;
      }
      let name = entry.file_name();
      if let Some((stamp, seq)) = name.to_str().and_then(|n| {
        let (st, sq) = n.strip_prefix(base)?.strip_prefix('.')?.split_once('.')?;
        let sb = st.as_bytes();
        if !matches!(sb.len(), 10 | 13 | 16)
          || !sb.iter().enumerate().all(|(i, &c)| if matches!(i, 4 | 7 | 10 | 13) { c == b'-' } else { c.is_ascii_digit() })
          || sq.is_empty()
          || !sq.bytes().all(|c| c.is_ascii_digit())
        {
          return None;
        }
        let mut key = [0u8; 16];
        key[..sb.len()].copy_from_slice(sb);
        sq.parse().ok().map(|s| (key, s))
      }) {
        out.push(((stamp, seq, name), entry.file_type().is_ok_and(|ft| ft.is_file())));
      }
    }
    Ok((out, truncated))
  }
  #[derive(Clone, Default)]
  pub struct FileExporterConfig {
    pub path: PathBuf,
    pub exporter: ExporterConfig,
    pub rotation: RotationPolicy,
    pub max_files: Option<usize>,
  }
  impl FileExporterConfig {
    pub fn new(path: impl Into<PathBuf>) -> Self {
      Self { path: path.into(), ..Self::default() }
    }
    pub fn with_exporter_config(mut self, exporter: ExporterConfig) -> Self {
      self.exporter = exporter;
      self
    }
    pub fn with_rotation(mut self, rotation: RotationPolicy) -> Self {
      self.rotation = rotation;
      self
    }
    pub fn with_max_files(mut self, max_files: Option<usize>) -> Self {
      self.max_files = max_files;
      self
    }
  }
  struct FileState {
    dir: CapDir,
    file_name: String,
    policy: (u64, u64),
    max_files: Option<usize>,
    file: Option<File>,
    write_buf: Vec<u8>,
    size: u64,
    bucket: Option<u64>,
    last_archive: Option<(u64, [u8; 16], usize, u64)>,
    archives: Option<VecDeque<CachedArchive>>,
    max_scan_entries: usize,
    last_error: Arc<ErrorSlot>,
  }
  impl FileState {
    const fn cadence_secs(&self) -> u64 {
      if self.policy.0 == 0 { 86_400 } else { self.policy.0 / 1_000 }
    }
    fn bucket_for(&self, ts: u64) -> (u64, u64, u64, bool) {
      let bms = self.policy.0;
      if bms == 0 {
        return (0, 0, u64::MAX, false);
      }
      if let Some(c) = self.bucket {
        let b0 = c.saturating_mul(bms);
        let b1 = b0.saturating_add(bms);
        if ts >= b0 && ts < b1 {
          return (c, b0, b1.saturating_sub(1), false);
        }
      }
      let b = ts / bms;
      let b0 = b.saturating_mul(bms);
      (b, b0, b0.saturating_add(bms).saturating_sub(1), self.bucket.is_some_and(|c| b > c && self.size > 0))
    }
    fn open_in_dir(&mut self, override_bucket: Option<u64>) -> io::Result<()> {
      let file = open_regular_file_in_dir(&self.dir, OsStr::new(&self.file_name), true)?;
      let meta = file.metadata()?;
      let mtime_bucket = (meta.len() > 0).then(|| meta.modified().ok()?.duration_since(std::time::UNIX_EPOCH).ok().map(|d| d.as_secs() / self.cadence_secs())).flatten();
      (self.file, self.size, self.bucket) = (Some(file), meta.len(), override_bucket.or(self.bucket).or(mtime_bucket));
      Ok(())
    }
    fn flush_buf(&mut self) -> io::Result<()> {
      if !self.write_buf.is_empty()
        && let Some(file) = self.file.as_mut()
      {
        let res = file.write_all(&self.write_buf);
        self.write_buf.clear();
        return res;
      }
      Ok(())
    }
    fn archive_active_file(&mut self, archive_bucket: u64) -> io::Result<Option<(OsString, [u8; 16], u64)>> {
      match self.dir.symlink_metadata(&self.file_name) {
        Ok(m) if !m.is_file() => return Err(invalid(if m.file_type().is_symlink() { "symlinked log file" } else { "log path is not a regular file" })),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
        Ok(_) => {}
      }
      let (sb, sl, mut seq) = match self.last_archive {
        Some((b, sb, sl, s)) if b == archive_bucket => (sb, sl, s.checked_add(1).ok_or_else(|| invalid("archive sequence overflow"))?),
        _ => {
          let (days, hour, min, len) = match self.cadence_secs() {
            3_600 => (archive_bucket / 24, (archive_bucket % 24) as usize, 0, 13),
            60 => (archive_bucket / 1_440, ((archive_bucket % 1_440) / 60) as usize, (archive_bucket % 60) as usize, 16),
            _ => (archive_bucket, 0, 0, 10),
          };
          let mut buf = [0u8; 16];
          buf[..10].copy_from_slice(&format_ymd(days as i64).ok_or_else(|| invalid("invalid archive date"))?);
          for (off, v) in [(10, hour), (13, min)] {
            if len > off {
              buf[off..off + 3].copy_from_slice(&[b'-', DEC_DIGITS_LUT[v * 2], DEC_DIGITS_LUT[v * 2 + 1]]);
            }
          }
          (buf, len, 1)
        }
      };
      let (stamp, mut scanned) = (std::str::from_utf8(&sb[..sl]).map_err(|_| invalid("invalid archive date"))?, false);
      for _ in 0..64 {
        let cand = format!("{}.{stamp}.{seq:06}", self.file_name);
        match self.dir.hard_link(&self.file_name, &self.dir, &cand) {
          Ok(()) => {
            if self.dir.symlink_metadata(&cand).is_ok_and(|m| m.file_type().is_symlink() || !m.is_file()) {
              let _ = self.dir.remove_file(&cand);
              return Err(invalid("symlinked log file"));
            }
            if let Err(e) = self.dir.remove_file(&self.file_name)
              && e.kind() != io::ErrorKind::NotFound
            {
              let _ = self.dir.remove_file(&cand);
              return Err(e);
            }
            self.last_archive = Some((archive_bucket, sb, sl, seq));
            return Ok(Some((OsString::from(cand), sb, seq)));
          }
          Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
          Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
          Err(e) if e.kind() == io::ErrorKind::Unsupported => match self.dir.symlink_metadata(&cand) {
            Err(me) if me.kind() == io::ErrorKind::NotFound => {
              self.dir.rename(&self.file_name, &self.dir, &cand)?;
              self.last_archive = Some((archive_bucket, sb, sl, seq));
              return Ok(Some((OsString::from(cand), sb, seq)));
            }
            Ok(_) => {}
            Err(me) => return Err(me),
          },
          Err(e) => return Err(e),
        }
        if !std::mem::replace(&mut scanned, true) {
          seq = scan_archives(&self.dir, &self.file_name, self.max_scan_entries)?.0.into_iter().filter(|((d, _, _), _)| d == &sb).map(|((_, s, _), _)| s).max().unwrap_or(seq).max(seq);
        }
        seq = seq.checked_add(1).ok_or_else(|| invalid("archive sequence overflow"))?;
      }
      Err(io::Error::new(io::ErrorKind::AlreadyExists, "exceeded 64 archive collision retries"))
    }
    fn prune_cached(&mut self, max_files: usize) -> io::Result<()> {
      let (archives, truncated) = match self.archives.as_mut() {
        Some(a) => (a, false),
        None => {
          let (entries, trunc) = scan_archives(&self.dir, &self.file_name, self.max_scan_entries)?;
          let mut found: Vec<_> = entries.into_iter().filter_map(|(a, reg)| reg.then_some(a)).collect();
          found.sort_unstable_by_key(|a| (a.0, a.1));
          (self.archives.insert(VecDeque::from(found)), trunc)
        }
      };
      let mut err = None;
      while archives.len() > max_files
        && let Some((_, _, old)) = archives.front()
      {
        if let Err(e) = self.dir.symlink_metadata(old).and_then(|m| if m.is_file() { self.dir.remove_file(old) } else { Ok(()) })
          && e.kind() != io::ErrorKind::NotFound
        {
          err = Some(e);
          break;
        }
        archives.pop_front();
      }
      if truncated {
        self.archives = None;
        err.get_or_insert_with(|| io::Error::other(format!("archive scan truncated after {} entries", self.max_scan_entries)));
      }
      err.map_or(Ok(()), Err)
    }
    fn write_batch(&mut self, ts: u64, bytes: &[u8]) -> io::Result<()> {
      let (rec_len, (bms, max_b)) = (bytes.len() as u64, self.policy);
      let over_size = max_b != u64::MAX && self.size > 0 && self.size.saturating_add(rec_len) > max_b;
      let (b, _, _, crossed) = self.bucket_for(ts);
      let b = if bms == 0 { if over_size { ts / (self.cadence_secs() * 1_000) } else { 0 } } else { b };
      if bms > 0 && !crossed && self.bucket.is_none_or(|cur| b > cur) {
        self.bucket = Some(b);
      }
      let rotate = crossed || over_size;
      if rotate {
        self.flush_buf()?;
        self.file = None;
        if let Some((target, sb, seq)) = self.archive_active_file(self.bucket.unwrap_or(b))?
          && let Some(archives) = self.archives.as_mut()
        {
          let pos = if archives.back().is_none_or(|l| (l.0, l.1) <= (sb, seq)) { archives.len() } else { archives.iter().position(|c| (c.0, c.1) > (sb, seq)).unwrap_or(archives.len()) };
          archives.insert(pos, (sb, seq, target));
        }
        self.open_in_dir(Some(b))?;
      }
      if self.file.is_none() {
        self.open_in_dir(None)?;
      }
      if self.write_buf.len() + bytes.len() > FILE_WRITE_BUF_CAP {
        self.flush_buf()?;
      }
      if bytes.len() >= FILE_WRITE_BUF_CAP {
        self.file.as_mut().map_or(Ok(()), |f| f.write_all(bytes))?;
      } else {
        self.write_buf.extend_from_slice(bytes);
      }
      self.size = self.size.saturating_add(rec_len);
      if rotate && let Some(limit) = self.max_files {
        self.prune_cached(limit)?;
      }
      Ok(())
    }
  }
  pub struct FileExporter {
    config: ExporterConfig,
    backend: ConsoleBackend,
    last_error: Arc<ErrorSlot>,
  }
  impl FileExporter {
    pub fn new(config: FileExporterConfig) -> io::Result<Self> {
      Self::new_with_scan_limit_for_test(config, 16_384)
    }
    #[doc(hidden)]
    pub fn new_with_scan_limit_for_test(config: FileExporterConfig, max_scan_entries: usize) -> io::Result<Self> {
      let (cap, max_bytes, (_, bms, limit)) = (config.exporter.queue_capacity, config.exporter.queue_max_bytes, config.rotation.parts());
      if limit == Some(0) || config.max_files == Some(0) || cap == 0 || max_bytes == 0 {
        return Err(invalid("rotation size, max_files, queue_capacity, and queue_max_bytes must be greater than 0"));
      }
      let path = &config.path;
      let file_name = (!path.as_os_str().is_empty() && !has_trailing_separator(path)).then(|| path.file_name()?.to_str()).flatten().ok_or_else(|| invalid("invalid log file name"))?.to_owned();
      let dir = create_dir_all_nofollow(path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new(".")), true)?;
      let last_error = Arc::default();
      let mut state = FileState {
        dir,
        file_name,
        policy: (bms, limit.unwrap_or(u64::MAX)),
        max_files: config.max_files,
        file: None,
        write_buf: Vec::with_capacity(FILE_WRITE_BUF_CAP),
        size: 0,
        bucket: None,
        last_archive: None,
        archives: None,
        max_scan_entries,
        last_error: Arc::clone(&last_error),
      };
      state.open_in_dir(None)?;
      Ok(Self { config: config.exporter, backend: ConsoleBackend::lazy("cordis-file", 2, cap, max_bytes, Sink::File(Box::new(state))), last_error })
    }
    pub fn last_error(&self) -> Option<String> {
      self.last_error.get()
    }
    pub fn dropped_count(&self) -> u64 {
      self.backend.dropped_count()
    }
    pub fn shutdown(&self) {
      self.backend.sync(true);
    }
    fn write_record(&self, msg: &Arc<Message>, opts: FormatOptions) -> Result<(), String> {
      self.backend.send(msg, opts, self.config.backpressure, false, &self.last_error)
    }
  }
  impl Exporter for FileExporter {
    fn config(&self) -> ExporterConfig {
      self.config.clone()
    }
    fn export(&self, msg: &Message) -> Result<(), String> {
      self.write_record(&Arc::new(msg.clone()), FormatOptions::from_config(&self.config))
    }
    fn export_shared(&self, msg: &Arc<Message>) -> Result<(), String> {
      self.write_record(msg, FormatOptions::from_config(&self.config))
    }
    fn export_with_config(&self, msg: &Arc<Message>, cfg: &ExporterConfig) -> Result<(), String> {
      self.write_record(msg, FormatOptions::from_config(cfg))
    }
    fn flush(&self) {
      self.backend.sync(false);
    }
    fn dropped_count(&self) -> u64 {
      self.backend.dropped_count()
    }
  }
  impl Drop for FileExporter {
    fn drop(&mut self) {
      self.backend.sync(true);
    }
  }
}
#[cfg(not(target_arch = "wasm32"))]
pub use backend::{FileExporter, FileExporterConfig};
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
    let backend = backend::ConsoleBackend::stdio(config.queue_capacity, config.queue_max_bytes, &last_error);
    Self { config, backend, last_error }
  }
  pub fn last_error(&self) -> Option<String> {
    self.last_error.get()
  }
  pub fn dropped_count(&self) -> u64 {
    self.backend.dropped_count()
  }
  pub fn shutdown(&self) {
    self.backend.sync(true);
  }
  fn write_record(&self, msg: &Arc<Message>, opts: FormatOptions) -> Result<(), String> {
    let is_stderr = matches!(self.config.stream, ConsoleStream::Stderr) || matches!(msg.kind, LoggerType::Error | LoggerType::Warn);
    self.backend.send(msg, opts, self.config.backpressure, is_stderr, &self.last_error)
  }
}
impl Exporter for ConsoleExporter {
  fn config(&self) -> ExporterConfig {
    self.config.clone()
  }
  fn export(&self, msg: &Message) -> Result<(), String> {
    self.write_record(&Arc::new(msg.clone()), FormatOptions::from_config(&self.config))
  }
  fn export_shared(&self, msg: &Arc<Message>) -> Result<(), String> {
    self.write_record(msg, FormatOptions::from_config(&self.config))
  }
  fn export_with_config(&self, msg: &Arc<Message>, cfg: &ExporterConfig) -> Result<(), String> {
    self.write_record(msg, FormatOptions::from_config(cfg))
  }
  fn flush(&self) {
    self.backend.sync(false);
  }
  fn dropped_count(&self) -> u64 {
    self.backend.dropped_count()
  }
}
impl Drop for ConsoleExporter {
  fn drop(&mut self) {
    self.backend.sync(true);
  }
}
