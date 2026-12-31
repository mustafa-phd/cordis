use super::*;

pub(super) struct MemoryFileHandle {
  pub(super) handle_id: u64,
  pub(super) fs: Arc<MemInner>,
  pub(super) node: Arc<RwLock<FileNode>>,
  pub(super) root: String,
  pub(super) key: String,
  pub(super) url: Url,
  pub(super) can_read: bool,
  pub(super) can_write: bool,
  pub(super) append: bool,
  pub(super) closed: AtomicBool,
  pub(super) held_lock: AtomicU8,
}
impl MemoryFileHandle {
  fn check_open(&self) -> FsResult<()> {
    ensure(!self.closed.load(Ordering::Acquire), || inv_path(&self.url, "file handle is closed"))
  }
  fn check_access(&self, allowed: bool, op: &str) -> FsResult<()> {
    self.check_open()?;
    ensure(allowed, || fserr(FsErrorCode::PermissionDenied, &self.url, format!("file handle not opened for {op}")))
  }
  fn acquire_lock(&self, exclusive: bool, waiter: Option<(&mut Option<u64>, &Waker)>) -> FsResult<bool> {
    self.check_open()?;
    let (ok, wakers) = {
      let node = read(&self.node);
      let mut lk = lock(&node.lock);
      self.check_open()?;
      let cur = self.held_lock.load(Ordering::Relaxed);
      let (ok, wakers) = match (exclusive, cur) {
        (true, LOCK_EXCLUSIVE) | (false, LOCK_SHARED) => (true, Vec::new()),
        (true, _) if lk.exclusive.is_some() || lk.shared > usize::from(cur == LOCK_SHARED) => (false, Vec::new()),
        (true, _) => {
          lk.shared -= usize::from(cur == LOCK_SHARED);
          lk.exclusive = Some(self.handle_id);
          self.held_lock.store(LOCK_EXCLUSIVE, Ordering::Relaxed);
          (true, Vec::new())
        }
        (false, LOCK_EXCLUSIVE) => {
          lk.exclusive = None;
          lk.shared += 1;
          self.held_lock.store(LOCK_SHARED, Ordering::Relaxed);
          (true, lk.waiters.take_all())
        }
        (false, _) if lk.exclusive.is_some() => (false, Vec::new()),
        (false, _) => {
          lk.shared += 1;
          self.held_lock.store(LOCK_SHARED, Ordering::Relaxed);
          (true, Vec::new())
        }
      };
      if let Some((slot, waker)) = waiter {
        if ok { lk.waiters.unregister(slot) } else { lk.waiters.register(slot, waker) }
      }
      (ok, wakers)
    };
    WaiterQueue::wake(wakers);
    Ok(ok)
  }
  fn release_lock(&self, wake_always: bool) {
    let wakers = {
      let node = read(&self.node);
      let mut lk = lock(&node.lock);
      let cur = self.held_lock.swap(LOCK_NONE, Ordering::Relaxed);
      match cur {
        LOCK_SHARED => lk.shared = lk.shared.saturating_sub(1),
        LOCK_EXCLUSIVE if lk.exclusive == Some(self.handle_id) => lk.exclusive = None,
        _ => {}
      }
      if cur != LOCK_NONE || wake_always { lk.waiters.take_all() } else { Vec::new() }
    };
    WaiterQueue::wake(wakers);
  }
  fn mutate_node_ex<T>(&self, bump_mtime: bool, f: impl FnOnce(&mut FileNode) -> FsResult<T>) -> FsResult<T> {
    self.check_access(self.can_write, "writing")?;
    let out = {
      let mut g = write(&self.node);
      let out = f(&mut g)?;
      if bump_mtime {
        g.meta.mtime = now_millis();
      }
      g.version = self.fs.next_ver();
      out
    };
    if self.fs.watchers.has_any() && read(&self.fs.state).entry(&self.root, &self.key).and_then(Entry::file_node).is_some_and(|n| Arc::ptr_eq(n, &self.node)) {
      self.fs.watchers.dispatch((self.root.clone(), vec![PendingEvent::simple(self.key.clone(), false, WatchEventKind::Modify)]));
    }
    Ok(out)
  }
  fn mutate_node<T>(&self, f: impl FnOnce(&mut FileNode) -> FsResult<T>) -> FsResult<T> {
    self.mutate_node_ex(true, f)
  }
  fn write_slices_impl<B: AsRef<[u8]>>(&self, offset: u64, bufs: &[B]) -> FsResult<(usize, u64)> {
    let max = self.fs.max_file_bytes;
    let total_u64: u64 = bufs.iter().try_fold(0u64, |acc, b| acc.checked_add(b.as_ref().len() as u64)).ok_or_else(|| size_limit_err(u64::MAX, max, &self.url))?;
    if total_u64 == 0 {
      return self.check_access(self.can_write, "writing").map(|()| (0, offset));
    }
    let total = usize::try_from(total_u64).map_err(|_| size_limit_err(total_u64, max, &self.url))?;
    self.mutate_node(|g| {
      let start_u64 = if self.append { g.data.len() as u64 } else { offset };
      let end_u64 = start_u64.checked_add(total_u64).ok_or_else(|| size_limit_err(u64::MAX, max, &self.url))?;
      ensure(end_u64 <= max, || size_limit_err(end_u64, max, &self.url))?;
      let end = usize::try_from(end_u64).map_err(|_| fserr(FsErrorCode::Unknown, &self.url, "write offset overflow"))?;
      let new_len = end_u64.max(g.data.len() as u64);
      g.quota.bytes.adjust(g.tracked_bytes, new_len, &self.url)?;
      let vec = Arc::make_mut(&mut g.data);
      if self.append {
        vec.reserve(total);
        bufs.iter().for_each(|b| vec.extend_from_slice(b.as_ref()));
      } else {
        if end > vec.len() {
          vec.resize(end, 0);
        }
        let mut pos = start_u64 as usize;
        for b in bufs {
          let b = b.as_ref();
          vec[pos..pos + b.len()].copy_from_slice(b);
          pos += b.len();
        }
      }
      g.tracked_bytes = new_len;
      Ok((total, end_u64))
    })
  }
  fn write_impl(&self, offset: u64, data: &[u8]) -> FsResult<(usize, u64)> {
    self.write_slices_impl(offset, &[data])
  }
  fn write_vectored_impl(&self, offset: u64, bufs: &[Vec<u8>]) -> FsResult<(usize, u64)> {
    self.write_slices_impl(offset, bufs)
  }
  fn lock_fut(&self, exclusive: bool) -> BoxFuture<'_, FsResult<()>> {
    Box::pin(WaiterFuture::new(
      move |slot, waker| match self.acquire_lock(exclusive, Some((slot, waker))) {
        Ok(false) => Poll::Pending,
        res => Poll::Ready(res.map(|_| ())),
      },
      move |slot| lock(&read(&self.node).lock).waiters.unregister(slot),
    ))
  }
}
impl FileHandle for MemoryFileHandle {
  fwd_file_handle! {
    read_at(&self, offset: u64, len: usize) -> Vec<u8> => ready_fut((|| {
      self.check_access(self.can_read, "reading")?;
      let g = read(&self.node);
      if len == 0 || offset >= g.data.len() as u64 { return Ok(Vec::new()); }
      let start = offset as usize;
      Ok(g.data[start..start.saturating_add(len.min(MAX_READ_AT_LEN)).min(g.data.len())].to_vec())
    })());
    read_vectored_at(&self, offset: u64, lens: Vec<usize>) -> Vec<Vec<u8>> => ready_fut((|| {
      self.check_access(self.can_read, "reading")?;
      let g = read(&self.node);
      let mut out = Vec::with_capacity(lens.len());
      if offset >= g.data.len() as u64 {
        out.resize_with(lens.len(), Vec::new);
        return Ok(out);
      }
      let (mut pos, mut rem) = (offset as usize, MAX_READ_AT_LEN);
      for len in lens {
        let take = len.min(rem).min(g.data.len().saturating_sub(pos));
        out.push(if take == 0 { Vec::new() } else { g.data[pos..pos + take].to_vec() });
        pos += take;
        rem -= take;
      }
      Ok(out)
    })());
    write_at(&self, offset: u64, data: Vec<u8>) -> usize => ready_fut(self.write_impl(offset, &data).map(|(n, _)| n));
    write_vectored_at(&self, offset: u64, bufs: Vec<Vec<u8>>) -> usize => ready_fut(self.write_vectored_impl(offset, &bufs).map(|(n, _)| n));
    append_write(&self, offset: u64, data: Vec<u8>) -> (usize, u64) => ready_fut(self.write_impl(offset, &data));
    append_write_vectored(&self, offset: u64, bufs: Vec<Vec<u8>>) -> (usize, u64) => ready_fut(self.write_vectored_impl(offset, &bufs));
    truncate(&self, len: u64) -> () => ready_fut(self.mutate_node(|g| truncate_node(g, len, self.fs.max_file_bytes, &self.url)));
    stat(&self) -> Stats => ready_fut(self.check_open().map(|()| {
      let g = read(&self.node);
      g.meta.stats(EntryType::File, g.data.len() as u64, Some(format_version(g.version)))
    }));
    set_permissions(&self, mode: u32) -> () => ready_fut(self.mutate_node_ex(false, |g| {
      g.meta.mode = mode & 0o7777;
      Ok(())
    }));
    set_times(&self, times: FileTimes) -> () => ready_fut(self.mutate_node_ex(false, |g| {
      if let Some(mt) = times.modified_ms {
        g.meta.mtime = mt;
      }
      if let Some(at) = times.accessed_ms {
        g.meta.atime = at;
      }
      Ok(())
    }));
    sync_data(&self) -> () => ready_fut(self.check_open());
    sync_all(&self) -> () => ready_fut(self.check_open());
    lock(&self) -> () => self.lock_fut(true);
    lock_shared(&self) -> () => self.lock_fut(false);
    try_lock(&self) -> () => ready_fut(self.acquire_lock(true, None).and_then(|ok| ensure(ok, || fserr(FsErrorCode::Busy, &self.url, "file is locked"))));
    try_lock_shared(&self) -> () => ready_fut(self.acquire_lock(false, None).and_then(|ok| ensure(ok, || fserr(FsErrorCode::Busy, &self.url, "file is locked"))));
    unlock(&self) -> () => ready_fut(self.check_open().map(|()| self.release_lock(false)));
    close(&self) -> () => ready_fut((self.closed.store(true, Ordering::Release), self.release_lock(true), Ok(())).2);
  }
}
impl Drop for MemoryFileHandle {
  fn drop(&mut self) {
    if self.held_lock.load(Ordering::Relaxed) != LOCK_NONE {
      self.release_lock(false);
    }
  }
}
