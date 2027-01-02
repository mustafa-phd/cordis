use super::*;

pub(super) fn read_grow(buf: &mut Vec<u8>, max_len: usize, mut chunk: usize, url: &Url, mut read_next: impl FnMut(usize, &mut [u8]) -> FsResult<Option<usize>>) -> FsResult<()> {
  while buf.len() < max_len {
    let (want, start) = ((max_len - buf.len()).min(chunk), buf.len());
    buf.try_reserve(want).map_err(|e| fserr(FsErrorCode::Unknown, url, format!("failed to allocate read buffer: {e}")))?;
    buf.resize(start + want, 0);
    let Some(filled) = read_next(start, &mut buf[start..])? else {
      buf.truncate(start);
      break;
    };
    buf.truncate(start + filled);
    if filled < want {
      break;
    }
    chunk = (chunk * 2).min(CHUNK);
  }
  Ok(())
}

fn read_at_buf(file: &std::fs::File, offset: u64, dst: &mut [u8], url: &Url) -> FsResult<usize> {
  read_loop(dst, url, |slice, done| Ok(read_at_file(file, slice, offset.checked_add(done as u64).ok_or_else(|| inv(url, "read offset overflow"))?)))
}

fn advance_iov_cursor(bufs: &[Vec<u8>], idx: &mut usize, in_buf: &mut usize, mut rem: usize) {
  while rem > 0 && *idx < bufs.len() {
    let avail = bufs[*idx].len() - *in_buf;
    if rem < avail {
      *in_buf += rem;
      return;
    }
    rem -= avail;
    *idx += 1;
    *in_buf = 0;
  }
}

#[cfg(unix)]
fn preadv_bufs(file: &std::fs::File, offset: u64, bufs: &mut [Vec<u8>], url: &Url) -> FsResult<usize> {
  let (mut total, mut idx, mut in_buf) = (0usize, 0usize, 0usize);
  while idx < bufs.len() {
    if in_buf >= bufs[idx].len() {
      (idx, in_buf) = (idx + 1, 0);
      continue;
    }
    let cur_off = offset.checked_add(total as u64).ok_or_else(|| inv(url, "read offset overflow"))?;
    if cur_off > i64::MAX as u64 {
      break;
    }
    let mut iov = Vec::with_capacity((bufs.len() - idx).min(MAX_IOV));
    let (first, rest) = bufs[idx..].split_first_mut().unwrap();
    iov.push(io::IoSliceMut::new(&mut first[in_buf..]));
    for b in rest.iter_mut().filter(|b| !b.is_empty()).take(MAX_IOV - 1) {
      iov.push(io::IoSliceMut::new(b));
    }
    let n = retry_io(url, Op::Read, || Ok(rustix::io::preadv(file, &mut iov, cur_off).map_err(io::Error::from)))?;
    if n == 0 {
      break;
    }
    total += n;
    advance_iov_cursor(bufs, &mut idx, &mut in_buf, n);
  }
  Ok(total)
}

#[cfg(not(unix))]
fn preadv_bufs(file: &std::fs::File, offset: u64, bufs: &mut [Vec<u8>], url: &Url) -> FsResult<usize> {
  let mut total = 0usize;
  for b in bufs {
    if b.is_empty() {
      continue;
    }
    let cur_off = offset.checked_add(total as u64).ok_or_else(|| inv(url, "read offset overflow"))?;
    let n = read_at_buf(file, cur_off, b, url)?;
    total += n;
    if n < b.len() {
      break;
    }
  }
  Ok(total)
}

fn write_vectored_loop(bufs: &[Vec<u8>], url: &Url, mut f: impl FnMut(&[io::IoSlice<'_>], usize) -> FsResult<io::Result<usize>>) -> FsResult<usize> {
  let (mut total, mut idx, mut in_buf) = (0usize, 0usize, 0usize);
  while idx < bufs.len() {
    if in_buf >= bufs[idx].len() {
      (idx, in_buf) = (idx + 1, 0);
      continue;
    }
    let mut iov = Vec::with_capacity((bufs.len() - idx).min(MAX_IOV));
    iov.push(io::IoSlice::new(&bufs[idx][in_buf..]));
    for b in bufs[idx + 1..].iter().filter(|b| !b.is_empty()).take(MAX_IOV - 1) {
      iov.push(io::IoSlice::new(b));
    }
    let n = match retry_io(url, Op::Mut, || f(&iov, total))? {
      0 => return Err(io_err(io::Error::new(ErrorKind::WriteZero, "failed to write whole buffer"), url, Op::Mut)),
      n => n,
    };
    total += n;
    advance_iov_cursor(bufs, &mut idx, &mut in_buf, n);
  }
  Ok(total)
}

#[cfg(unix)]
type LockKey = (u64, u64);
#[cfg(not(unix))]
type LockKey = String;

struct LockWaiters {
  key: LockKey,
  state: Mutex<WaiterQueue>,
}
impl Drop for LockWaiters {
  fn drop(&mut self) {
    let mut table = lock_mutex(&LOCAL_LOCK_TABLE);
    if table.get(&self.key).is_some_and(|w| w.strong_count() == 0) {
      table.remove(&self.key);
    }
  }
}
static LOCAL_LOCK_TABLE: LazyLock<Mutex<FastHashMap<LockKey, Weak<LockWaiters>>>> = LazyLock::new(|| Mutex::new(FastHashMap::default()));

pub(in crate::local) struct LocalFileHandle {
  file: RwLock<Option<Arc<std::fs::File>>>,
  waiters: Arc<LockWaiters>,
  url: Url,
  can_read: bool,
  can_write: bool,
  append: bool,
  max_read_bytes: Option<u64>,
  bytes_read: Arc<AtomicU64>,
}
impl LocalFileHandle {
  pub(in crate::local) fn new(file: std::fs::File, meta: &Metadata, url: Url, can_read: bool, can_write: bool, append: bool, max_read_bytes: Option<u64>) -> Self {
    #[cfg(unix)]
    let key = dev_ino_of(meta);
    #[cfg(not(unix))]
    let key = {
      let _ = meta;
      url.as_str().to_owned()
    };
    let waiters = {
      let mut table = lock_mutex(&LOCAL_LOCK_TABLE);
      table.get(&key).and_then(Weak::upgrade).unwrap_or_else(|| {
        #[cfg(unix)]
        let k2 = key;
        #[cfg(not(unix))]
        let k2 = key.clone();
        let arc = Arc::new(LockWaiters { key: k2, state: Mutex::new(WaiterQueue::default()) });
        table.insert(key, Arc::downgrade(&arc));
        arc
      })
    };
    Self { file: RwLock::new(Some(Arc::new(file))), waiters, url, can_read, can_write, append, max_read_bytes, bytes_read: Arc::new(AtomicU64::new(0)) }
  }
  fn wake_waiters(&self) {
    WaiterQueue::wake(lock_mutex(&self.waiters.state).take_all());
  }
  fn try_lock_raw(&self, exclusive: bool) -> FsResult<bool> {
    let file = self.get_file()?;
    match if exclusive { file.try_lock() } else { file.try_lock_shared() } {
      Ok(()) => Ok(true),
      Err(std::fs::TryLockError::WouldBlock) => Ok(false),
      Err(std::fs::TryLockError::Error(e)) => Err(io_err(e, &self.url, Op::Mut)),
    }
  }
  fn try_lock_sync(&self, exclusive: bool) -> FsResult<()> {
    ensure(self.try_lock_raw(exclusive)?, || fserr(FsErrorCode::Busy, &self.url, "file is locked"))?;
    if !exclusive {
      self.wake_waiters();
    }
    Ok(())
  }
  fn lock_async(&self, exclusive: bool) -> BoxFuture<'_, FsResult<()>> {
    match self.try_lock_sync(exclusive) {
      Err(e) if e.code == FsErrorCode::Busy => {}
      res => return ready_fut(res),
    }
    Box::pin(async move {
      let mut backoff_ms = 1u64;
      loop {
        let notified = WaiterFuture::new(
          |slot, waker| {
            let mut st = lock_mutex(&self.waiters.state);
            match self.try_lock_raw(exclusive) {
              Ok(false) => {
                st.register(slot, waker);
                Poll::Pending
              }
              res => {
                st.unregister(slot);
                Poll::Ready(res.map(|_| ()))
              }
            }
          },
          |slot| lock_mutex(&self.waiters.state).unregister(slot),
        );
        let timer = tokio::time::sleep(std::time::Duration::from_millis(backoff_ms));
        pin_mut!(notified, timer);
        match future::select(notified, timer).await {
          future::Either::Left((res, _)) => {
            if res.is_ok() && !exclusive {
              self.wake_waiters();
            }
            return res;
          }
          future::Either::Right(((), _)) => backoff_ms = (backoff_ms * 2).min(50),
        }
      }
    })
  }
  fn get_file(&self) -> FsResult<Arc<std::fs::File>> {
    lock_read(&self.file).as_ref().map(Arc::clone).ok_or_else(|| inv(&self.url, "file handle is closed"))
  }
  fn get_file_for(&self, allowed: bool, what: &str) -> FsResult<Arc<std::fs::File>> {
    let file = self.get_file()?;
    ensure(allowed, || fserr(FsErrorCode::PermissionDenied, &self.url, format!("file handle not opened for {what}")))?;
    Ok(file)
  }
  fn run_with<T: Send + 'static>(&self, res: FsResult<Arc<std::fs::File>>, f: impl FnOnce(Arc<std::fs::File>, Url) -> FsResult<T> + Send + 'static) -> BoxFuture<'_, FsResult<T>> {
    let url = self.url.clone();
    Box::pin(async move { spawn_fs(move || f(res?, url)).await })
  }
  fn run_write(&self, offset: u64, is_empty: bool, want_pos: bool, f: impl FnOnce(&std::fs::File, &Url, bool) -> FsResult<usize> + Send + 'static) -> BoxFuture<'_, FsResult<(usize, u64)>> {
    let file_res = self.get_file_for(self.can_write, "writing");
    if is_empty {
      return ready_fut(file_res.map(|_| (0, offset)));
    }
    let append = self.append;
    self.run_with(file_res, move |file, url| {
      let n = f(&file, &url, append)?;
      let pos = if append {
        if want_pos {
          use std::io::Seek as _;
          (&*file).stream_position().map_err(|e| io_err(e, &url, Op::Mut))?
        } else {
          0
        }
      } else {
        offset.saturating_add(n as u64)
      };
      Ok((n, pos))
    })
  }
  fn write_impl(&self, offset: u64, data: Vec<u8>, want_pos: bool) -> BoxFuture<'_, FsResult<(usize, u64)>> {
    self.run_write(offset, data.is_empty(), want_pos, move |file, url, append| {
      if append {
        use std::io::Write as _;
        write_all_loop(&data, url, |slice, _| Ok((&*file).write(slice)))
      } else {
        write_all_loop(&data, url, |slice, done| Ok(write_at_file(file, slice, offset.checked_add(done as u64).ok_or_else(|| inv(url, "write offset overflow"))?)))
      }
    })
  }
  fn write_vectored_impl(&self, offset: u64, bufs: Vec<Vec<u8>>, want_pos: bool) -> BoxFuture<'_, FsResult<(usize, u64)>> {
    self.run_write(offset, bufs.iter().all(Vec::is_empty), want_pos, move |file, url, append| {
      if append {
        use std::io::Write as _;
        write_vectored_loop(&bufs, url, |iov, _| Ok((&*file).write_vectored(iov)))
      } else {
        #[cfg(unix)]
        {
          write_vectored_loop(&bufs, url, |iov, done| {
            let cur_off = offset.checked_add(done as u64).filter(|&o| o <= i64::MAX as u64).ok_or_else(|| inv(url, "write offset overflow"))?;
            Ok(rustix::io::pwritev(file, iov, cur_off).map_err(io::Error::from))
          })
        }
        #[cfg(not(unix))]
        {
          let mut total = 0usize;
          for b in &bufs {
            if !b.is_empty() {
              total += write_all_loop(b, url, |slice, done| {
                let cur_off = offset.checked_add((total + done) as u64).ok_or_else(|| inv(url, "write offset overflow"))?;
                Ok(write_at_file(file, slice, cur_off))
              })?;
            }
          }
          Ok(total)
        }
      }
    })
  }
}
impl FileHandle for LocalFileHandle {
  fn read_at(&self, offset: u64, len: usize) -> BoxFuture<'_, FsResult<Vec<u8>>> {
    let file_res = self.get_file_for(self.can_read, "reading");
    if len == 0 || (cfg!(unix) && offset > i64::MAX as u64) {
      return ready_fut(file_res.map(|_| Vec::new()));
    }
    let (max_read_bytes, bytes_read) = (self.max_read_bytes, Arc::clone(&self.bytes_read));
    self.run_with(file_res, move |file, url| {
      let mut max_len = len.min(MAX_READ_AT_LEN);
      if let Some(max) = max_read_bytes {
        max_len = max_len.min(read_probe_cap(bytes_read.load(Ordering::Acquire), max, &url)?);
      }
      let out = if max_len <= SMALL_READ_STACK {
        read_chunk_with(max_len, |dst| read_at_buf(&file, offset, dst, &url))?
      } else {
        let meta_hint = file.metadata().ok().map_or(0, |m| m.len()).saturating_sub(offset);
        let first_cap = if meta_hint == 0 { SMALL_READ_STACK.min(max_len) } else { usize::try_from(meta_hint).unwrap_or(max_len).saturating_add(1).min(max_len) };
        let mut out = read_chunk_with(first_cap, |dst| read_at_buf(&file, offset, dst, &url))?;
        if out.len() == first_cap {
          let init_chunk = SMALL_READ_STACK.max(CHUNK.min(max_len - out.len()));
          read_grow(&mut out, max_len, init_chunk, &url, |start, dst| match offset.checked_add(start as u64).filter(|&o| !cfg!(unix) || o <= i64::MAX as u64) {
            Some(cur_off) => read_at_buf(&file, cur_off, dst, &url).map(Some),
            None => Ok(None),
          })?;
        }
        out
      };
      check_read_limit_atomic(&bytes_read, out.len(), max_read_bytes, &url)?;
      Ok(out)
    })
  }
  fn read_vectored_at(&self, offset: u64, lens: Vec<usize>) -> BoxFuture<'_, FsResult<Vec<Vec<u8>>>> {
    let file_res = self.get_file_for(self.can_read, "reading");
    let max_read_bytes = self.max_read_bytes;
    let total_budget = match max_read_bytes.map(|max| read_probe_cap(self.bytes_read.load(Ordering::Acquire), max, &self.url)).transpose() {
      Ok(probe) => probe.map_or(MAX_READ_AT_LEN, |p| MAX_READ_AT_LEN.min(p)),
      Err(err) => return ready_fut(file_res.and_then(|_| Err(err))),
    };
    let (mut rem, mut total) = (total_budget, 0usize);
    let mut clamped = Vec::with_capacity(lens.len());
    for len in lens {
      let take = len.min(rem);
      clamped.push(take);
      rem -= take;
      total += take;
    }
    if total == 0 || (cfg!(unix) && offset > i64::MAX as u64) {
      return ready_fut(file_res.map(|_| vec![Vec::new(); clamped.len()]));
    }
    let bytes_read = Arc::clone(&self.bytes_read);
    self.run_with(file_res, move |file, url| {
      let mut bufs = Vec::with_capacity(clamped.len());
      for l in clamped {
        let mut v = Vec::new();
        if l > 0 {
          v.try_reserve_exact(l).map_err(|e| fserr(FsErrorCode::Unknown, &url, format!("failed to allocate read buffer: {e}")))?;
          v.resize(l, 0);
        }
        bufs.push(v);
      }
      let read_n = preadv_bufs(&file, offset, &mut bufs, &url)?;
      check_read_limit_atomic(&bytes_read, read_n, max_read_bytes, &url)?;
      let mut rem = read_n;
      for b in &mut bufs {
        let filled = b.len().min(rem);
        b.truncate(filled);
        rem -= filled;
      }
      Ok(bufs)
    })
  }
  fwd_file_handle! {
    write_at(&self, offset: u64, data: Vec<u8>) -> usize => { let f = self.write_impl(offset, data, false); Box::pin(async move { f.await.map(|(n, _)| n) }) };
    write_vectored_at(&self, offset: u64, bufs: Vec<Vec<u8>>) -> usize => { let f = self.write_vectored_impl(offset, bufs, false); Box::pin(async move { f.await.map(|(n, _)| n) }) };
    append_write(&self, offset: u64, data: Vec<u8>) -> (usize, u64) => self.write_impl(offset, data, true);
    append_write_vectored(&self, offset: u64, bufs: Vec<Vec<u8>>) -> (usize, u64) => self.write_vectored_impl(offset, bufs, true);
    truncate(&self, len: u64) -> () => self.run_with(self.get_file_for(self.can_write, "writing"), move |file, url| file.set_len(len).map_err(|e| io_err(e, &url, Op::Mut)));
    stat(&self) -> Stats => self.run_with(self.get_file(), move |file, url| file.metadata().map(|m| std_to_stats(&m)).map_err(|e| io_err(e, &url, Op::Read)));
    set_permissions(&self, mode: u32) -> () => self.run_with(self.get_file_for(self.can_write, "writing"), move |file, url| set_std_permissions(&file, mode, &url));
    set_times(&self, times: FileTimes) -> () => self.run_with(self.get_file_for(self.can_write, "writing"), move |file, url| file.set_times(to_std_file_times(times, &url)?).map_err(|e| io_err(e, &url, Op::Mut)));
    sync_data(&self) -> () => self.run_with(self.get_file(), move |file, url| file.sync_data().map_err(|e| io_err(e, &url, Op::Mut)));
    sync_all(&self) -> () => self.run_with(self.get_file(), move |file, url| file.sync_all().map_err(|e| io_err(e, &url, Op::Mut)));
    lock(&self) -> () => self.lock_async(true);
    lock_shared(&self) -> () => self.lock_async(false);
    try_lock(&self) -> () => ready_fut(self.try_lock_sync(true));
    try_lock_shared(&self) -> () => ready_fut(self.try_lock_sync(false));
    unlock(&self) -> () => {
      let waiters = Arc::clone(&self.waiters);
      self.run_with(self.get_file(), move |file, url| {
        let res = file.unlock().map_err(|e| io_err(e, &url, Op::Mut));
        drop(file);
        if res.is_ok() {
          WaiterQueue::wake(lock_mutex(&waiters.state).take_all());
        }
        res
      })
    };
    close(&self) -> () => {
      let file = lock_write(&self.file).take();
      let waiters = Arc::clone(&self.waiters);
      if let Some(f) = file {
        Box::pin(async move {
          let _ = spawn_fs(move || {
            drop(f);
            WaiterQueue::wake(lock_mutex(&waiters.state).take_all());
            Ok(())
          })
          .await;
          Ok(())
        })
      } else {
        self.wake_waiters();
        ready_fut(Ok(()))
      }
    };
  }
}
impl Drop for LocalFileHandle {
  fn drop(&mut self) {
    if let Some(f) = lock_write(&self.file).take() {
      let waiters = Arc::clone(&self.waiters);
      if let Ok(rt) = tokio::runtime::Handle::try_current() {
        rt.spawn_blocking(move || {
          drop(f);
          WaiterQueue::wake(lock_mutex(&waiters.state).take_all());
        });
        return;
      }
      drop(f);
    }
    self.wake_waiters();
  }
}

pub(in crate::local) fn stream_from_file(sf: std::fs::File, initial: Option<Vec<u8>>, rem: Option<u64>, max_read: Option<(u64, u64)>, url: Url) -> ByteStream {
  let queue = initial.filter(|b| !b.is_empty()).map_or_else(VecDeque::new, |b| VecDeque::from([Ok(b)]));
  batched_stream((sf, rem, max_read), queue, url, |(mut sf, mut rem, mut max_read), u| {
    let mut batch = VecDeque::with_capacity(READ_BATCH_CHUNKS);
    for _ in 0..READ_BATCH_CHUNKS {
      let mut to_read = rem.map_or(CHUNK, |r| r.min(CHUNK as u64) as usize);
      if let Some((read_so_far, max)) = max_read {
        to_read = to_read.min(read_probe_cap(read_so_far, max, u)?);
      }
      if to_read == 0 {
        break;
      }
      let buf = read_chunk_std(&mut sf, to_read, u)?;
      let n = buf.len();
      if let Some((ref mut read_so_far, max)) = max_read {
        *read_so_far = read_so_far.saturating_add(n as u64);
        ensure(*read_so_far <= max, || read_limit_err(*read_so_far, max, u))?;
      }
      if n > 0 {
        rem = rem.map(|r| r.saturating_sub(n as u64));
        batch.push_back(Ok(buf));
      }
      if n < to_read {
        return Ok((batch, None));
      }
    }
    Ok((batch, (rem != Some(0)).then_some((sf, rem, max_read))))
  })
}
type BatchFn<S, T> = fn(S, &Url) -> FsResult<(VecDeque<FsResult<T>>, Option<S>)>;
pub(in crate::local) fn batched_stream<S: Send + 'static, T: Send + 'static>(
  state: S, initial: VecDeque<FsResult<T>>, url: Url, next_batch: BatchFn<S, T>,
) -> std::pin::Pin<Box<dyn futures_util::Stream<Item = FsResult<T>> + Send>> {
  Box::pin(stream::unfold((Some(state), initial, Arc::new(url)), move |(st_opt, mut q, u)| async move {
    if let Some(item) = q.pop_front() {
      return Some((item, (st_opt, q, u)));
    }
    let (st, u_t) = (st_opt?, Arc::clone(&u));
    match spawn_fs(move || next_batch(st, &u_t)).await {
      Ok((mut batch, next_st)) => Some((batch.pop_front()?, (next_st, batch, u))),
      Err(e) => Some((Err(e), (None, VecDeque::new(), u))),
    }
  }))
}
pub(in crate::local) async fn stream_write_chunks<F: Send + 'static>(
  mut file: F, mut body: ByteStream, url: &Arc<Url>, is_conf: bool, flush_first: bool, write_fn: fn(&mut F, &[u8]) -> io::Result<()>,
) -> FsResult<(F, Vec<u8>)> {
  let (mut pending, mut wrote_first) = (Vec::new(), false);
  while let Some(chunk) = body.next().await.transpose()? {
    if chunk.is_empty() {
      continue;
    }
    let direct = pending.is_empty() && (chunk.len() >= CHUNK || (flush_first && !wrote_first));
    if !direct {
      if pending.is_empty() {
        pending.reserve(CHUNK.min(chunk.len().max(8192)));
      }
      pending.extend_from_slice(&chunk);
      if pending.len() < CHUNK {
        continue;
      }
    }
    wrote_first |= direct;
    let (batch, u) = (if direct { chunk } else { std::mem::take(&mut pending) }, Arc::clone(url));
    let (next_f, mut buf) = spawn_fs(move || write_fn(&mut file, &batch).map_err(|e| err_for(is_conf, e, &u, Op::Mut)).map(|()| (file, batch))).await?;
    file = next_f;
    if !direct {
      buf.clear();
      pending = buf;
    }
  }
  Ok((file, pending))
}
type OpenWriteResult = (std::fs::File, Option<(u64, u64)>, u64);
pub(in crate::local) fn open_for_write(path: &Path, root: Option<&Path>, cache: Option<&RootCache>, url: &Url, opts: &WriteOptions, truncate_on_open: bool) -> FsResult<OpenWriteResult> {
  let (no_im, create_new) = (opts.if_match.is_none(), opts.if_match.is_none() && opts.exclusive);
  let spec = SafeOpenOptions {
    read: false,
    write: !opts.append,
    append: opts.append,
    create: no_im && !opts.exclusive,
    create_new,
    truncate: truncate_on_open && no_im && !opts.append && !opts.exclusive,
    mode: no_im.then_some(opts.mode).flatten(),
    ..Default::default()
  };
  let (sf, meta) = open_local(path, root, cache, url, Op::Mut, spec, opts.if_match.as_deref())?;
  let (orig_len, created, me) = (meta.len(), create_new.then(|| dev_ino_of(&meta)), |e| io_err(e, url, Op::Mut));
  let prep = (|| -> FsResult<()> {
    #[cfg(unix)]
    opts.mode.map(|m| sf.set_permissions(std::fs::Permissions::from_mode(m & 0o7777))).transpose().map_err(me)?;
    (!no_im && !opts.append).then(|| sf.set_len(0)).transpose().map_err(me)?;
    Ok(())
  })();
  if let Err(err) = prep {
    drop(sf);
    if let Some(di) = created {
      unlink_if_inode(path, root, cache, di, url);
    }
    return Err(err);
  }
  Ok((sf, created, orig_len))
}

#[cfg(unix)]
pub(in crate::local) fn open_anon_temp_in_dir(dir: &CapDir, mode: u32) -> io::Result<std::fs::File> {
  use rustix::fs::{Mode, openat};
  use std::os::fd::AsFd as _;
  let raw_mode = Mode::from_raw_mode((mode & 0o7777) as _);
  #[cfg(any(target_os = "linux", target_os = "android"))]
  match openat(dir.as_fd(), ".", OFlags::TMPFILE | OFlags::RDWR | OFlags::EXCL | OFlags::CLOEXEC, raw_mode) {
    Ok(fd) => return Ok(std::fs::File::from(fd)),
    Err(Errno::OPNOTSUPP | Errno::INVAL | Errno::ISDIR | Errno::NOSYS) => {}
    Err(e) => return Err(io::Error::from(e)),
  }
  let flags = OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
  for attempt in 0..crate::service::ATOMIC_TEMP_ATTEMPTS {
    let name = crate::path::next_temp_name("");
    match openat(dir.as_fd(), &name, flags, raw_mode) {
      Ok(fd) => {
        let file = std::fs::File::from(fd);
        dir.remove_file(&name)?;
        return Ok(file);
      }
      Err(Errno::EXIST) if attempt + 1 < crate::service::ATOMIC_TEMP_ATTEMPTS => continue,
      Err(e) => return Err(io::Error::from(e)),
    }
  }
  Err(io::Error::new(ErrorKind::AlreadyExists, "failed to allocate temporary file"))
}

#[cfg(windows)]
pub(in crate::local) fn open_anon_temp_in_dir(dir: &CapDir, _mode: u32) -> io::Result<std::fs::File> {
  use cap_std::fs::{OpenOptions as CapOpenOptions, OpenOptionsExt as _};
  const FILE_FLAG_DELETE_ON_CLOSE: u32 = 0x0400_0000;
  let mut opts = CapOpenOptions::new();
  opts.read(true).write(true).create_new(true).custom_flags(FILE_FLAG_DELETE_ON_CLOSE);
  for attempt in 0..crate::service::ATOMIC_TEMP_ATTEMPTS {
    let name = crate::path::next_temp_name("");
    match dir.open_with(&name, &opts) {
      Ok(file) => return Ok(file.into_std()),
      Err(e) if e.kind() == ErrorKind::AlreadyExists && attempt + 1 < crate::service::ATOMIC_TEMP_ATTEMPTS => continue,
      Err(e) => return Err(e),
    }
  }
  Err(io::Error::new(ErrorKind::AlreadyExists, "failed to allocate temporary file"))
}

#[cfg(not(any(unix, windows)))]
pub(in crate::local) fn open_anon_temp_in_dir(_dir: &CapDir, _mode: u32) -> io::Result<std::fs::File> {
  Err(io::Error::new(ErrorKind::Unsupported, "anonymous temporary files are unsupported on this platform"))
}

pub(in crate::local) fn open_temp_file_sync(path: &Path, root: Option<&Path>, cache: Option<&RootCache>, mode: Option<u32>, url: Url, max_read_bytes: Option<u64>) -> FsResult<Box<dyn FileHandle>> {
  let confined = root.is_some();
  let dir_handle = if confined {
    let mut target = Target::open(path, root, cache, &url, Op::Mut, false, false)?;
    if target.is_root {
      target.handle
    } else {
      let dir = target.run_io(true, true, &url, Op::Mut, false, |tg| if tg.is_root { open_dir_step(&tg.handle, OsStr::new("."), false) } else { tg.handle.open_dir(&tg.rel) })?;
      CapHandle::Owned(dir)
    }
  } else {
    CapHandle::Owned(open_ambient_dir(path).map_err(|e| io_err(e, &url, Op::Mut))?)
  };
  let file = open_anon_temp_in_dir(&dir_handle, mode.unwrap_or(0o600)).map_err(|e| err_for(confined, e, &url, Op::Mut))?;
  #[cfg(unix)]
  if let Some(m) = mode {
    file.set_permissions(std::fs::Permissions::from_mode(m & 0o7777)).map_err(|e| err_for(confined, e, &url, Op::Mut))?;
  }
  let meta = file.metadata().map_err(|e| err_for(confined, e, &url, Op::Mut))?;
  Ok(Box::new(LocalFileHandle::new(file, &meta, url, true, true, false, max_read_bytes)) as Box<dyn FileHandle>)
}
