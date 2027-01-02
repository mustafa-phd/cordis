use super::file::FileState;
use std::cell::Cell;
use std::io::{self, BufWriter, Write};
use std::sync::{
  Condvar, LazyLock, OnceLock,
  atomic::{AtomicUsize, fence},
  mpsc as std_mpsc,
};
use std::thread;
use std::time::{Duration, Instant};

use super::*;
const INLINE_ENCODE_THRESHOLD: usize = 4 * 1024;
pub(super) const FILE_WRITE_BUF_CAP: usize = 128 * 1024;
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
  crate::tls_shard_idx(&PRODUCER_SHARD, &NEXT_SHARD, QUEUE_SHARDS)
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
struct Shard {
  avail: AtomicU64,
  state: Mutex<ShardState>,
}
fn disconnected_err() -> io::Error {
  io::Error::new(io::ErrorKind::BrokenPipe, STATIC_ERRS[3])
}
#[cold]
fn handle_reopens(sink: &mut Sink, closed: bool, reopens: &mut Vec<std_mpsc::SyncSender<io::Result<()>>>) {
  let res = if closed { Err(disconnected_err()) } else { sink.reopen() };
  let mut it = reopens.drain(..);
  if let Some(first) = it.next() {
    match res {
      Ok(()) => {
        let _ = first.send(Ok(()));
        it.for_each(|ack| _ = ack.send(Ok(())));
      }
      Err(e) => {
        let (kind, msg) = (e.kind(), e.to_string());
        let _ = first.send(Err(e));
        it.for_each(|ack| _ = ack.send(Err(io::Error::new(kind, msg.clone()))));
      }
    }
  }
}
#[derive(Default)]
struct ParkState {
  flushes: Vec<std_mpsc::SyncSender<()>>,
  reopens: Vec<std_mpsc::SyncSender<io::Result<()>>>,
}
impl ParkState {
  fn is_empty(&self) -> bool {
    self.flushes.is_empty() && self.reopens.is_empty()
  }
}
#[derive(Default)]
struct SharedQueue {
  cap: AtomicU64,
  max_bytes: AtomicU64,
  batch_items: AtomicU64,
  batch_bytes: AtomicU64,
  debt_items: AtomicU64,
  debt_bytes: AtomicU64,
  shard_arena_cap: usize,
  global_avail: CachePadded<AtomicU64>,
  non_empty_mask: CachePadded<AtomicU64>,
  worker_sleeping: CachePadded<AtomicBool>,
  waiters_full: CachePadded<AtomicUsize>,
  closed: AtomicBool,
  urgent: AtomicBool,
  shards: [CachePadded<Shard>; QUEUE_SHARDS],
  park: Mutex<ParkState>,
  not_empty: Condvar,
  not_full: Condvar,
}
impl SharedQueue {
  #[inline]
  fn has_budget(&self, shard_idx: usize) -> bool {
    let local = self.shards[shard_idx].0.avail.load(Ordering::Relaxed);
    let (items, bytes) = (local >> ITEMS_SHIFT, local & BYTES_MASK);
    if items > 0 && bytes > 0 {
      return true;
    }
    self.has_budget_slow(shard_idx, items, bytes)
  }
  #[cold]
  fn has_budget_slow(&self, shard_idx: usize, mut items: u64, mut bytes: u64) -> bool {
    let g = self.global_avail.0.load(Ordering::Relaxed);
    items |= g >> ITEMS_SHIFT;
    bytes |= g & BYTES_MASK;
    if items > 0 && bytes > 0 {
      return true;
    }
    for (j, shard) in self.shards.iter().enumerate() {
      if j == shard_idx {
        continue;
      }
      let av = shard.0.avail.load(Ordering::Relaxed);
      items |= av >> ITEMS_SHIFT;
      bytes |= av & BYTES_MASK;
      if items > 0 && bytes > 0 {
        return true;
      }
    }
    false
  }
  #[inline]
  fn try_take_local(&self, shard_idx: usize, charged: u64) -> bool {
    let need = (1u64 << ITEMS_SHIFT) | charged;
    self.shards[shard_idx].0.avail.try_update(Ordering::Relaxed, Ordering::Relaxed, |av| ((av >> ITEMS_SHIFT) >= 1 && (av & BYTES_MASK) >= charged).then(|| av - need)).is_ok()
  }
  fn pull_from_global(&self, shard_idx: usize, charged: u64) -> bool {
    let local = self.shards[shard_idx].0.avail.load(Ordering::Relaxed);
    let want_items = if (local >> ITEMS_SHIFT) < 1 { self.batch_items.load(Ordering::Relaxed) } else { 0 };
    let local_bytes = local & BYTES_MASK;
    let want_bytes = if local_bytes < charged { self.batch_bytes.load(Ordering::Relaxed).max(charged - local_bytes) } else { 0 };
    if want_items == 0 && want_bytes == 0 {
      return true;
    }
    let mut taken = 0u64;
    let _ = self.global_avail.0.try_update(Ordering::Relaxed, Ordering::Relaxed, |g| {
      let t = ((g >> ITEMS_SHIFT).min(want_items) << ITEMS_SHIFT) | (g & BYTES_MASK).min(want_bytes);
      if t == 0 {
        return None;
      }
      taken = t;
      Some(g - t)
    });
    if taken != 0 {
      self.shards[shard_idx].0.avail.fetch_add(taken, Ordering::Relaxed);
      true
    } else {
      false
    }
  }
  fn reclaim_to_global(&self, skip_idx: usize) {
    let mut reclaimed = 0u64;
    for (j, shard) in self.shards.iter().enumerate() {
      if j != skip_idx && shard.0.avail.load(Ordering::Relaxed) != 0 {
        reclaimed += shard.0.avail.swap(0, Ordering::Relaxed);
      }
    }
    if reclaimed != 0 {
      self.global_avail.0.fetch_add(reclaimed, Ordering::Relaxed);
    }
  }
  #[inline]
  fn try_acquire(&self, shard_idx: usize, charged: u64) -> bool {
    self.try_take_local(shard_idx, charged) || self.try_acquire_slow(shard_idx, charged)
  }
  #[cold]
  fn try_acquire_slow(&self, shard_idx: usize, charged: u64) -> bool {
    if self.pull_from_global(shard_idx, charged) && self.try_take_local(shard_idx, charged) {
      return true;
    }
    self.reclaim_to_global(shard_idx);
    self.pull_from_global(shard_idx, charged) && self.try_take_local(shard_idx, charged)
  }
  fn pay_debt(atom: &AtomicU64, amount: u64) -> u64 {
    if amount == 0 || atom.load(Ordering::Acquire) == 0 {
      return 0;
    }
    match atom.try_update(Ordering::AcqRel, Ordering::Acquire, |d| (d > 0).then(|| d - d.min(amount))) {
      Ok(prev) => prev.min(amount),
      Err(_) => 0,
    }
  }
  fn release_budget(&self, mut items: u64, mut bytes: u64) {
    if self.debt_items.load(Ordering::Relaxed) != 0 {
      items -= Self::pay_debt(&self.debt_items, items);
    }
    if self.debt_bytes.load(Ordering::Relaxed) != 0 {
      bytes -= Self::pay_debt(&self.debt_bytes, bytes);
    }
    let delta = (items << ITEMS_SHIFT) | bytes;
    if delta != 0 {
      self.global_avail.0.fetch_add(delta, Ordering::Release);
    }
    fence(Ordering::SeqCst);
    if self.waiters_full.0.load(Ordering::Relaxed) == 0 {
      return;
    }
    let _g = lock(&self.park);
    self.not_full.notify_all();
  }
  fn resize(&self, cap: usize, max_bytes: usize) -> Result<(), &'static str> {
    let _g = lock(&self.park);
    if self.closed.load(Ordering::Acquire) {
      return Err("exporter worker disconnected");
    }
    let new_cap = (cap.max(1) as u64).min((1u64 << 24) - 1);
    let new_bytes = (max_bytes.max(1) as u64).min(BYTES_MASK);
    let old_cap = self.cap.swap(new_cap, Ordering::AcqRel);
    let old_bytes = self.max_bytes.swap(new_bytes, Ordering::AcqRel);
    if new_cap == old_cap && new_bytes == old_bytes {
      return Ok(());
    }
    self.batch_items.store((new_cap / QUEUE_SHARDS as u64).max(1), Ordering::Release);
    self.batch_bytes.store((new_bytes / QUEUE_SHARDS as u64).max(1), Ordering::Release);
    self.reclaim_to_global(usize::MAX);
    if new_cap > old_cap {
      let add = new_cap - old_cap;
      let credit = add - Self::pay_debt(&self.debt_items, add);
      if credit > 0 {
        self.global_avail.0.fetch_add(credit << ITEMS_SHIFT, Ordering::Release);
      }
    } else if new_cap < old_cap {
      self.debt_items.fetch_add(old_cap - new_cap, Ordering::AcqRel);
      loop {
        let d = self.debt_items.load(Ordering::Acquire);
        if d == 0 {
          break;
        }
        let taken = match self.global_avail.0.try_update(Ordering::AcqRel, Ordering::Acquire, |g| {
          let t = (g >> ITEMS_SHIFT).min(d);
          (t > 0).then(|| g - (t << ITEMS_SHIFT))
        }) {
          Ok(prev) => (prev >> ITEMS_SHIFT).min(d),
          Err(_) => 0,
        };
        if taken == 0 {
          break;
        }
        let paid = Self::pay_debt(&self.debt_items, taken);
        if taken > paid {
          self.global_avail.0.fetch_add((taken - paid) << ITEMS_SHIFT, Ordering::Release);
        }
      }
    }
    if new_bytes > old_bytes {
      let add = new_bytes - old_bytes;
      let credit = add - Self::pay_debt(&self.debt_bytes, add);
      if credit > 0 {
        self.global_avail.0.fetch_add(credit, Ordering::Release);
      }
    } else if new_bytes < old_bytes {
      self.debt_bytes.fetch_add(old_bytes - new_bytes, Ordering::AcqRel);
      loop {
        let d = self.debt_bytes.load(Ordering::Acquire);
        if d == 0 {
          break;
        }
        let taken = match self.global_avail.0.try_update(Ordering::AcqRel, Ordering::Acquire, |g| {
          let t = (g & BYTES_MASK).min(d);
          (t > 0).then(|| g - t)
        }) {
          Ok(prev) => (prev & BYTES_MASK).min(d),
          Err(_) => 0,
        };
        if taken == 0 {
          break;
        }
        let paid = Self::pay_debt(&self.debt_bytes, taken);
        if taken > paid {
          self.global_avail.0.fetch_add(taken - paid, Ordering::Release);
        }
      }
    }
    self.not_full.notify_all();
    Ok(())
  }
}
struct SendCtx<'a> {
  mode: BackpressureMode,
  dropped: &'a AtomicU64,
  last_error: &'a Arc<ErrorSlot>,
  err_base: u8,
  state: Option<&'a AtomicU8>,
  is_shared: bool,
}
impl SendCtx<'_> {
  fn is_closed(&self, q: &SharedQueue) -> bool {
    q.closed.load(Ordering::Acquire) || self.state.is_some_and(|c| (c.load(Ordering::Acquire) & STATE_CLOSED) != 0)
  }
  #[cold]
  fn fail(&self, disc: bool) -> Result<(), String> {
    let idx = usize::from(self.err_base) + usize::from(disc);
    self.last_error.bump_odd((idx + 1) as u8);
    Err(STATIC_ERRS[idx].to_owned())
  }
  #[cold]
  fn drop_lossy(&self) -> Result<(), String> {
    self.dropped.fetch_add(1, Ordering::Relaxed);
    self.fail(false)
  }
}
pub(super) enum Sink {
  Console { io: (BufWriter<io::Stdout>, BufWriter<io::Stderr>), cur_slot: Option<Arc<ErrorSlot>>, pending: [Vec<Arc<ErrorSlot>>; 2], dedicated: bool },
  File(Box<FileState>),
  Writer { io: BufWriter<Box<dyn Write + Send>>, last_error: Arc<ErrorSlot> },
}
impl Sink {
  fn console(cur_slot: Option<Arc<ErrorSlot>>, dedicated: bool) -> Self {
    Self::Console { io: (BufWriter::with_capacity(64 * 1024, io::stdout()), BufWriter::with_capacity(64 * 1024, io::stderr())), cur_slot, pending: [Vec::new(), Vec::new()], dedicated }
  }
  fn coalesce_budget(&self, ts: u64, len: usize) -> (u64, u64, u64) {
    let Self::File(fs) = self else { return (0, u64::MAX, u64::MAX) };
    let w = fs.bucket_for(ts);
    let max_b = fs.policy.1;
    let head = if max_b == u64::MAX {
      u64::MAX
    } else {
      let (cur, first) = (fs.size, len as u64);
      max_b.saturating_sub(if w.should_rotate || (cur > 0 && cur.saturating_add(first) > max_b) { first } else { cur.saturating_add(first) })
    };
    (w.start_ms, w.end_ms, head)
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
      Self::Writer { io, last_error } => match io.write_all(buf) {
        Ok(()) => last_error.clear_if_epoch(err_gen),
        Err(e) => last_error.set_err(e.to_string()),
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
      Self::Writer { io, last_error } => {
        let _ = io.flush().map_err(|e| last_error.set_err(e.to_string()));
      }
    }
  }
  fn reopen(&mut self) -> io::Result<()> {
    match self {
      Self::Console { .. } | Self::Writer { .. } => Ok(()),
      Self::File(fs) => fs.reopen(),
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
    let (batch_items, batch_bytes) = ((cap / QUEUE_SHARDS as u64).max(1), (max_bytes / QUEUE_SHARDS as u64).max(1));
    let shard_arena_cap = (max_bytes as usize).min(256 * 1024);
    let q = Arc::new(SharedQueue {
      cap: AtomicU64::new(cap),
      max_bytes: AtomicU64::new(max_bytes),
      batch_items: AtomicU64::new(batch_items),
      batch_bytes: AtomicU64::new(batch_bytes),
      shard_arena_cap,
      global_avail: CachePadded(AtomicU64::new((cap << ITEMS_SHIFT) | max_bytes)),
      ..SharedQueue::default()
    });
    let wq = Arc::clone(&q);
    let handle = thread::Builder::new()
      .name(name.to_owned())
      .spawn(move || {
        let (mut local, mut local_bytes, mut flushes, mut reopens) = (Vec::with_capacity((cap as usize).min(1024)), Vec::with_capacity(shard_arena_cap), Vec::new(), Vec::new());
        let (mut dirty_since, mut writes_since_check) = (None::<Instant>, 0u32);
        loop {
          let mut closed = false;
          let mut mask = if wq.urgent.load(Ordering::Acquire) { 0 } else { wq.non_empty_mask.0.swap(0, Ordering::AcqRel) };
          if mask == 0 {
            let mut p = lock(&wq.park);
            loop {
              closed = wq.closed.load(Ordering::Acquire);
              flushes.append(&mut p.flushes);
              reopens.append(&mut p.reopens);
              wq.urgent.store(closed, Ordering::Relaxed);
              if closed || !flushes.is_empty() || !reopens.is_empty() {
                mask = (1u64 << QUEUE_SHARDS) - 1;
                break;
              }
              wq.worker_sleeping.0.store(true, Ordering::SeqCst);
              mask = wq.non_empty_mask.0.swap(0, Ordering::SeqCst);
              if mask != 0 {
                wq.worker_sleeping.0.store(false, Ordering::Relaxed);
                break;
              }
              wq.reclaim_to_global(usize::MAX);
              let timed_out = if let Some(rem) = dirty_since.map(|s| WORKER_FLUSH_INTERVAL.saturating_sub(s.elapsed())) {
                rem.is_zero() || {
                  let (np, res) = wq.not_empty.wait_timeout(p, rem).unwrap_or_else(std::sync::PoisonError::into_inner);
                  p = np;
                  res.timed_out() && !wq.closed.load(Ordering::Acquire) && p.is_empty() && wq.non_empty_mask.0.load(Ordering::SeqCst) == 0
                }
              } else {
                p = wq.not_empty.wait(p).unwrap_or_else(std::sync::PoisonError::into_inner);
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
              let mut s = lock(&wq.shards[idx].0.state);
              if s.queue.is_empty() {
                continue;
              }
              std::mem::swap(&mut s.queue, &mut local);
              std::mem::swap(&mut s.encoded_bytes, &mut local_bytes);
              (local.len() as u64, std::mem::take(&mut s.queued_bytes))
            };
            let mut drain = local.drain(..);
            while let Some(QueuedRecord { mut payload, ts, is_stderr, mut err_gen, slot }) = drain.next() {
              let mut merged = 1u32;
              if let Payload::Inline(start, ref mut end) = payload {
                let (b0, b1, mut head) = sink.coalesce_budget(ts, *end - start);
                while head > 0
                  && let Some(QueuedRecord { payload: Payload::Inline(ns, ne), ts: nts, is_stderr: nerr, err_gen: ng, slot: nslot }) = drain.as_slice().first()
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
            wq.reclaim_to_global(usize::MAX);
            (dirty_since, writes_since_check) = (None, 0);
            flushes.drain(..).for_each(|ack| _ = ack.send(()));
          }
          if !reopens.is_empty() {
            handle_reopens(&mut sink, closed, &mut reopens);
            (dirty_since, writes_since_check) = (None, 0);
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
        p.flushes.drain(..).for_each(|ack| _ = ack.send(()));
        p.reopens.drain(..).for_each(|ack| _ = ack.send(Err(disconnected_err())));
        wq.not_full.notify_all();
      })
      .map_err(|e| format!("failed to spawn {name} worker: {e}"))?;
    Ok(Self { q, join: Mutex::new(Some(handle)) })
  }
  fn enqueue(&self, msg: &Arc<Message>, opts: FormatOptions, is_stderr: bool, ctx: &SendCtx<'_>) -> Result<(), String> {
    if ctx.is_closed(&self.q) {
      return ctx.fail(true);
    }
    let shard_idx = producer_shard_idx();
    if ctx.mode == BackpressureMode::Lossy && !self.q.has_budget(shard_idx) {
      return ctx.drop_lossy();
    }
    with_encoded_record(opts, msg, |bytes| {
      let (err_gen, len, ts) = ((ctx.last_error.state.0.load(Ordering::Relaxed) >> 32) as u32, bytes.len(), msg.ts);
      let (charged, block) = ((len as u64).min(BYTES_MASK), ctx.mode == BackpressureMode::Block);
      if charged > self.q.max_bytes.load(Ordering::Relaxed) {
        return ctx.drop_lossy();
      }
      if !self.q.try_acquire(shard_idx, charged) {
        if ctx.is_closed(&self.q) {
          return ctx.fail(true);
        }
        if !block {
          return ctx.drop_lossy();
        }
        let mut p = lock(&self.q.park);
        self.q.waiters_full.0.fetch_add(1, Ordering::Relaxed);
        fence(Ordering::SeqCst);
        let outcome = loop {
          if ctx.is_closed(&self.q) {
            break Err(true);
          }
          if charged > self.q.max_bytes.load(Ordering::Acquire) {
            break Err(false);
          }
          if self.q.try_acquire(shard_idx, charged) {
            break Ok(());
          }
          self.q.urgent.store(true, Ordering::Release);
          self.q.not_empty.notify_one();
          p = self.q.not_full.wait(p).unwrap_or_else(std::sync::PoisonError::into_inner);
        };
        self.q.waiters_full.0.fetch_sub(1, Ordering::Relaxed);
        drop(p);
        if let Err(disconnected) = outcome {
          return if disconnected { ctx.fail(true) } else { ctx.drop_lossy() };
        }
      }
      let wake = {
        let mut s = lock(&self.q.shards[shard_idx].0.state);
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
        let tag = Arc::as_ptr(ctx.last_error) as usize;
        let slot = (ctx.is_shared && (was_empty || s.last_tag != tag)).then(|| {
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
    .inspect_err(|err| ctx.last_error.set_err(err.clone()))?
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
        p.flushes.push(tx);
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
  fn reopen(&self) -> io::Result<()> {
    let rx = {
      let mut p = lock(&self.q.park);
      if self.q.closed.load(Ordering::Acquire) {
        return Err(disconnected_err());
      }
      let (tx, rx) = std_mpsc::sync_channel(1);
      p.reopens.push(tx);
      self.q.urgent.store(true, Ordering::SeqCst);
      self.q.not_empty.notify_one();
      rx
    };
    rx.recv().unwrap_or_else(|_| Err(disconnected_err()))
  }
}

static STDIO_WORKER_STARTED: AtomicBool = AtomicBool::new(false);
static STDIO_WORKER: LazyLock<Result<WorkerHandle, String>> = LazyLock::new(|| {
  STDIO_WORKER_STARTED.store(true, Ordering::Release);
  WorkerHandle::spawn("cordis-console-0", DEFAULT_QUEUE_CAPACITY, DEFAULT_QUEUE_MAX_BYTES, Sink::console(None, false))
});
struct LazyWorkerInit {
  name: &'static str,
  capacity: usize,
  max_bytes: usize,
  sink: Sink,
}
pub(super) struct LazyState {
  err_base: u8,
  dropped: AtomicU64,
  init: Mutex<Option<LazyWorkerInit>>,
  worker: OnceLock<Result<WorkerHandle, String>>,
}
pub(super) enum ConsoleBackend {
  Shared { state: AtomicU8, dropped: CachePadded<AtomicU64> },
  Lazy(Box<LazyState>),
}
impl ConsoleBackend {
  pub(super) fn lazy(name: &'static str, err_base: u8, cap: usize, max_bytes: usize, sink: Sink) -> Self {
    Self::Lazy(Box::new(LazyState { err_base, dropped: AtomicU64::new(0), init: Mutex::new(Some(LazyWorkerInit { name, capacity: cap, max_bytes, sink })), worker: OnceLock::new() }))
  }
  pub(super) fn stdio(cap: usize, max_bytes: usize, last_error: &Arc<ErrorSlot>) -> Self {
    if cap == DEFAULT_QUEUE_CAPACITY && max_bytes == DEFAULT_QUEUE_MAX_BYTES {
      Self::Shared { state: AtomicU8::new(0), dropped: CachePadded::default() }
    } else {
      Self::lazy("cordis-console", 0, cap, max_bytes, Sink::console(Some(Arc::clone(last_error)), true))
    }
  }
  pub(super) fn writer(cap: usize, max_bytes: usize, writer: Box<dyn Write + Send>, last_error: &Arc<ErrorSlot>) -> Self {
    Self::lazy("cordis-writer", 4, cap, max_bytes, Sink::Writer { io: BufWriter::with_capacity(64 * 1024, writer), last_error: Arc::clone(last_error) })
  }
  pub(super) fn send(&self, msg: &Arc<Message>, opts: FormatOptions, mode: BackpressureMode, is_stderr: bool, last_error: &Arc<ErrorSlot>) -> Result<(), String> {
    let (res, ctx) = match self {
      Self::Shared { state, dropped } => {
        let ctx = SendCtx { mode, dropped: &dropped.0, last_error, err_base: 0, state: Some(state), is_shared: true };
        let st = state.load(Ordering::Acquire);
        if (st & STATE_CLOSED) != 0 || (st != STATE_WROTE && (state.fetch_or(STATE_WROTE, Ordering::AcqRel) & STATE_CLOSED) != 0) {
          return ctx.fail(true);
        }
        (&*STDIO_WORKER, ctx)
      }
      Self::Lazy(w) => {
        let ctx = SendCtx { mode, dropped: &w.dropped, last_error, err_base: w.err_base, state: None, is_shared: false };
        let res = w.worker.get_or_init(|| {
          let init = lock(&w.init).take().ok_or_else(|| STATIC_ERRS[usize::from(w.err_base) + 1].to_owned())?;
          WorkerHandle::spawn(init.name, init.capacity, init.max_bytes, init.sink)
        });
        (res, ctx)
      }
    };
    res
      .as_ref()
      .map_err(|err| {
        ctx.last_error.set_err(err.clone());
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
  pub(super) fn update_queue_limits(&self, cap: usize, max_bytes: usize) -> Result<(), &'static str> {
    match self {
      Self::Shared { .. } => {
        if cap == DEFAULT_QUEUE_CAPACITY && max_bytes == DEFAULT_QUEUE_MAX_BYTES {
          Ok(())
        } else {
          Err("cannot resize shared console exporter queue")
        }
      }
      Self::Lazy(w) => {
        if let Some(init) = lock(&w.init).as_mut() {
          init.capacity = cap;
          init.max_bytes = max_bytes;
          return Ok(());
        }
        match w.worker.get_or_init(|| Err(STATIC_ERRS[usize::from(w.err_base) + 1].to_owned())) {
          Ok(handle) => handle.q.resize(cap, max_bytes),
          Err(_) => Err("exporter worker disconnected"),
        }
      }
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
  pub(super) fn reopen(&self) -> io::Result<()> {
    let Self::Lazy(w) = self else { return Ok(()) };
    if let Some(init) = lock(&w.init).as_mut() {
      return init.sink.reopen();
    }
    w.worker.get_or_init(|| Err(STATIC_ERRS[usize::from(w.err_base) + 1].to_owned())).as_ref().map_err(|msg| io::Error::new(io::ErrorKind::BrokenPipe, msg.clone()))?.reopen()
  }
}
